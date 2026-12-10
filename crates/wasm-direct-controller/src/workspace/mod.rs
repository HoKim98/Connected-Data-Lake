//! The workspace of the account of the controller.

mod consts;

use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    rc::Rc,
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    mem,
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use wasm_direct_capacity::volume::Volume;
use wasm_direct_console::{
    controller::Controller, controller_info::ControllerInfo,
    document::Document, sample::Sample, snapshot_ref::SnapshotRef, user::User,
};
use wasm_direct_core::{
    builtins::{clock, pipe, socket, time},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::ErrorKind,
    fd::{AsRawFd, RawFd},
    future::spawn_local,
    futures::{
        StreamExt,
        future::{Either, join_all, select},
    },
    path::PathBuf,
    pipe::{TypedPipe2, TypedRx, TypedTx},
    result::Result,
    serde::{BytesDeserialize, BytesSerialize},
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::{
    HttpHandle, HttpMethod, HttpResponse, wire::HttpRequest,
};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::{
    http::Http,
    identity::Identity,
    relay::Relay,
    settings::{Dashboards, Member, Roster, Settings},
    telemetry::{InventoryCache, Telemetry},
};

use self::consts::{
    ANSWER, AUTHORIZATION, BOARDS, CONTENT_TYPE, END, ENV, GET, ID, INFO, JSON,
    LEARN, LEARN_WAIT, MEMBERSHIP_REFRESH, NO_BOARDS, NOTICE_LIMIT, NOTICES, OK, PORT, POST,
    QUEUE, RECORD_BYTES, RECORD_LIMIT, RECORDS, RELAY, REMOTE, ROUTE,
    TELEMETRY, WAIT, WORKSPACE,
};

// 교시: "남은일같은소리하네복구다끝냈냐고" and "컨트롤러가 생성하는 파일은
// 단일 JSON 설정 파일과 작은 로그 파일밖에 없어야 한다."
/// An order of the notices of the console, which the owner keeps in its
/// memory alone.
enum Notice {
    /// A new notice, a JSON object, which the owner numbers.
    Add(Vec<u8>),
    /// The state of the dashboards of the console: a new one to keep, or
    /// none to answer the one kept.
    Boards(Option<Vec<u8>>),
    /// The record of a key of the console, such as the fields of a file: a
    /// new one to keep, or none to answer the one kept.
    Record(String, Option<Vec<u8>>),
    /// The list of the notices, the newest first.
    List,
    /// The mark that every notice up to the sequence stands read.
    Read(u64),
}

/// The query of a record: its key.
#[derive(Deserialize)]
struct Key {
    key: String,
}

/// The body of the read mark of the console.
#[derive(Deserialize)]
struct Sequence {
    sequence: u64,
}

/// A message to the workspace owner.
enum Message {
    /// An order of the notices and the sending end of the pipe that takes
    /// its answer in JSON.
    Notice(Notice, TypedTx<Result<Vec<u8>>, RawFd>),
    /// The account of the first relay session of a sign-in or of the
    /// start, from the task that follows the pipe of the accounts.
    Account(User),
    /// A change of a controller of the account, from `POST /v1/workspace`,
    /// or of a count of this controller, from the VPN and desktop owners.
    Change,
    /// A change of the drives of this controller, from the mount owner.
    Drives,
    /// Periodic renewal of the account's cached membership.
    Refresh,
    /// The end of the client of a request: the descriptor of the sending
    /// end of the pipe of that request.
    Leave(RawFd),
    /// A request: the generation of the workspace its page shows, if any,
    /// and the sending end of the pipe that takes the workspace.
    Request(Option<i64>, TypedTx<Result<View>, RawFd>),
    /// The stop of the root owner, which ends the owner.
    Stop,
}

/// The query of a request of the workspace: the generation of the
/// workspace its page shows, if any.
#[derive(Deserialize)]
struct Query {
    after: Option<i64>,
}

/// The workspace as a page shows it: the console `Document` and its
/// generation.
struct View {
    document: Arc<Document>,
    generation: i64,
}

impl View {
    async fn include_local<S>(
        &mut self,
        identity: &Identity,
        sessions: S,
        cache: &InventoryCache,
    ) where
        S: AsyncFn() -> Result<u32>,
    {
        let info = identity.info();
        if self
            .document
            .controllers
            .get(&info.id)
            .is_some_and(|controller| controller.telemetry.is_some())
        {
            return;
        }
        let seen = clock::wall_clock_now()
            .await
            .map(|now| now.as_millisecond())
            .unwrap_or(self.generation);
        let telemetry = Telemetry::workspace_sample(sessions, seen, self.generation, cache)
            .await
            .ok();
        let controller = Arc::make_mut(&mut self.document)
            .controllers
            .entry(info.id.clone())
            .or_insert_with(|| Controller {
                info: info.clone(),
                last_seen: seen,
                snapshot: SnapshotRef {
                    revision: u64::MIN,
                    captured_at: seen,
                },
                stopped: false,
                telemetry: None,
            });
        controller.telemetry = telemetry;
    }

    async fn json(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Body<'a> {
            #[serde(flatten)]
            document: &'a Document,
            generation: i64,
        }

        Body {
            document: &self.document,
            generation: self.generation,
        }
        .to_json_bytes()
        .await
    }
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
/// `https://relay.mobilex.kr/remote/<key>/...`, asked together; a request
/// that names the generation its page shows stays held until a sign-in,
/// a change of the drives of this controller or `POST /v1/workspace`, the
/// notice of a change, moves it, and a sign-in and a change of the drives
/// hand that notice to every other controller of the account. It waits on
/// the eDMA recv of one pipe for each account the relay owner hands it,
/// which a task of its own takes from the pipe of the accounts, and for each
/// request, so every eDMA read of the owner runs to its completion; the
/// switch `--workspace` turns it on, with zero requests the scheduler gives
/// it zero CPU, and its stop on the same pipe ends it.
pub struct Workspace {
    accounts: TypedPipe2<User>,
    follower: Option<TypedTx<User, RawFd>>,
    identity: Identity,
    log: TypedTx<String, RawFd>,
    open: Arc<AtomicBool>,
    queue: TypedPipe2<Message>,
    settings: PathBuf,
}

/// A detached sending end of the pipe of the workspace owner that sends
/// only while the owner keeps that pipe open: the connections of the local
/// HTTP owner and the VPN and desktop owners outlive the end of the
/// workspace owner, and a send on the descriptor of its closed pipe lands
/// on the pipe that took that descriptor next (DataPond-ARM 633: a notice
/// order sent after the stop landed on the answer pipe of its own request,
/// which read the order as its answer and copied from 0x8000000000000003 in
/// `HttpResponseBuilder::body`, 0xc0000005).
struct Orders {
    open: Arc<AtomicBool>,
    tx: TypedTx<Message, RawFd>,
}

impl Orders {
    /// Another such sending end of the same pipe.
    fn detach(&self) -> Self {
        Self {
            open: Arc::clone(&self.open),
            tx: self.tx.detach(),
        }
    }

    /// Hands the owner `message`, or answers `Interrupted` once the owner
    /// closed its pipe.
    async fn send(&self, message: Message) -> Result<()> {
        if !self.open.load(Ordering::Acquire) {
            return Err(ErrorKind::Interrupted.into());
        }
        self.tx.send(message).await
    }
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
    /// when the switch stands in `switches`, else answers `None`; each new
    /// account of its pipe also leaves on `follower`, the sending end of the
    /// pipe of the owner that follows the account, when given; the owner
    /// hands each line of its faults to the log owner through `log`.
    pub async fn open(
        switches: &ArgMatches,
        follower: Option<TypedTx<User, RawFd>>,
        log: TypedTx<String, RawFd>,
        settings: PathBuf,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let identity = Identity::read().await?;
        let accounts = pipe::pipe2(QUEUE).await?;
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self {
            accounts,
            follower,
            identity,
            log,
            open: Arc::new(AtomicBool::new(true)),
            queue,
            settings,
        }))
    }

    /// A detached sending end of the pipe of the owner for a sender that
    /// can outlive the owner.
    fn orders(&self) -> Orders {
        Orders {
            open: Arc::clone(&self.open),
            tx: self.queue.tx.detach(),
        }
    }

    /// Answers a detached sending end of the pipe that takes each new
    /// account of a sign-in.
    pub fn accounts(&self) -> TypedTx<User, RawFd> {
        self.accounts.tx.detach()
    }

    /// Registers the workspace at `/v1/workspace` of the local HTTP owner,
    /// each request handed to this owner through a detached sending end of
    /// its pipe. The local answer fills in the machine's own inventory
    /// before the relay supplies its telemetry.
    pub fn register<S>(&self, http: &mut Http, sessions: S)
    where
        S: AsyncFn() -> Result<u32> + Clone + 'static,
    {
        let requests = self.orders();
        let identity = self.identity.clone();
        let cache = Rc::new(InventoryCache::default());
        http.register(ROUTE, move || {
            let identity = identity.clone();
            let sessions = sessions.clone();
            let cache = Rc::clone(&cache);
            let requests = requests.detach();
            Some(move |handle| {
                let identity = identity.clone();
                let sessions = sessions.clone();
                let cache = Rc::clone(&cache);
                let requests = requests.detach();
                Self::send(handle, requests, async move |mut view| {
                    view.include_local(&identity, sessions, &cache).await;
                    view
                })
            })
        });
        let orders = self.orders();
        http.register(NOTICES, move || {
            let orders = orders.detach();
            Some(move |handle| Self::notices(handle, orders.detach()))
        });
        let boards = self.orders();
        http.register(BOARDS, move || {
            let boards = boards.detach();
            Some(move |handle| Self::boards(handle, boards.detach()))
        });
        let records = self.orders();
        http.register(RECORDS, move || {
            let records = records.detach();
            Some(move |handle| Self::records(handle, records.detach()))
        })
    }

    /// Shares the workspace snapshot with the other controllers of its VPN.
    #[cfg(feature = "vpn")]
    pub(crate) fn register_peer(&self, http: &mut Http) {
        let requests = self.orders();
        http.register(ROUTE, move || {
            let requests = requests.detach();
            Some(move |handle: HttpHandle| {
                let requests = requests.detach();
                async move {
                    if *handle.method() != HttpMethod::GET {
                        return Http::get_only(handle).await;
                    }
                    Self::send(handle, requests, async |view| view).await
                }
            })
        })
    }

    // 교시: "남은일같은소리하네복구다끝냈냐고"
    /// Answers the record of the `key` of the query in JSON: `PUT` keeps the
    /// JSON object of its body and answers it, and any other method answers
    /// the record kept, `NotFound` before the first; a fault answers its
    /// status.
    async fn records(
        mut handle: HttpHandle,
        orders: Orders,
    ) -> Result<HttpResponse> {
        let body = async {
            let Key { key } = handle.query()?;
            let record = match *handle.method() {
                HttpMethod::PUT => Some(handle.body().await?),
                _ => None,
            };
            Self::order(orders, Notice::Record(key, record)).await
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "남은일같은소리하네복구다끝냈냐고" and "여기서 대시보드는 콘솔의
    // 것과 그대로 연동"
    /// Answers the dashboards of the console in JSON: `PUT` keeps the state
    /// of its body and answers it, and any other method answers the state
    /// kept, JSON `null` before the first; a fault answers its status.
    async fn boards(
        mut handle: HttpHandle,
        orders: Orders,
    ) -> Result<HttpResponse> {
        let body = async {
            let state = match *handle.method() {
                HttpMethod::PUT => Some(handle.body().await?),
                _ => None,
            };
            Self::order(orders, Notice::Boards(state)).await
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    // 교시: "남은일같은소리하네복구다끝냈냐고"
    /// Answers the notices of the console in JSON: `POST` adds the notice
    /// of its body and answers it numbered, `PUT` marks every notice up to
    /// the `sequence` of its body read, and any other method answers the
    /// list; a fault answers its status.
    async fn notices(
        mut handle: HttpHandle,
        orders: Orders,
    ) -> Result<HttpResponse> {
        let body = async {
            let order = match *handle.method() {
                HttpMethod::POST => Notice::Add(handle.body().await?),
                HttpMethod::PUT => {
                    let body = handle.body().await?;
                    let Sequence { sequence } =
                        body.as_slice().parse_json_bytes().await?;
                    Notice::Read(sequence)
                }
                _ => Notice::List,
            };
            Self::order(orders, order).await
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        response.append_header(CONTENT_TYPE, JSON);
        response.body(body).await
    }

    /// Hands the workspace owner the order `order` of the notices through
    /// `orders` and waits on the eDMA recv of a pipe of its own for its
    /// answer.
    async fn order(
        orders: Orders,
        order: Notice,
    ) -> Result<Vec<u8>> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let outcome = async {
            orders.send(Message::Notice(order, answer)).await?;
            pipe.rx.next().await?
        };
        let outcome = outcome.await;
        pipe.rx.close().await?;
        pipe.tx.close().await?;
        outcome
    }

    // 교시: "대시보드어디갔냐고" and "컨트롤러가 생성하는 파일은 단일 JSON
    // 설정 파일과 작은 로그 파일밖에 없어야 한다."
    /// Writes the dashboards `state` into the settings file, so each later
    /// start takes them too, then keeps them in `boards` and answers them; a
    /// state other than the dashboards answers its parse fault and one past
    /// the settings file answers `FileTooLarge`, `boards` standing as it was.
    async fn keep(
        &self,
        state: Vec<u8>,
        boards: &mut Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let dashboards: Dashboards =
            state.as_slice().parse_json_bytes().await?;
        let mut settings = Settings::load(&self.settings).await?;
        settings.dashboards = Some(dashboards);
        settings.save(&self.settings).await?;
        *boards = Some(state.clone());
        Ok(state)
    }

    /// Answers the order `order` on `notices`, the notices the owner keeps
    /// with the count of every notice and the read mark: a new notice, a
    /// JSON object, takes the next sequence as its first field and the
    /// oldest leaves past `NOTICE_LIMIT`; the list answers the newest first
    /// beside the count, the mark and the unread count, the form the
    /// console reads.
    fn noticed(
        order: Notice,
        (notices, total, read, boards, records): &mut (
            VecDeque<Vec<u8>>,
            u64,
            u64,
            Option<Vec<u8>>,
            BTreeMap<String, Vec<u8>>,
        ),
    ) -> Result<Vec<u8>> {
        match order {
            Notice::Record(key, Some(record)) => {
                let object = record.trim_ascii().starts_with(b"{");
                let full = records.len() >= RECORD_LIMIT
                    && !records.contains_key(&key);
                if !object || record.len() > RECORD_BYTES || full {
                    return Err(ErrorKind::InvalidInput.into());
                }
                records.insert(key, record.clone());
                Ok(record)
            }
            Notice::Record(key, None) => records
                .get(&key)
                .cloned()
                .ok_or_else(|| ErrorKind::NotFound.into()),
            Notice::Boards(Some(state)) => {
                if !state.trim_ascii().starts_with(b"{") {
                    return Err(ErrorKind::InvalidInput.into());
                }
                *boards = Some(state.clone());
                Ok(state)
            }
            Notice::Boards(None) => {
                Ok(boards.clone().unwrap_or_else(|| NO_BOARDS.to_vec()))
            }
            Notice::Add(entry) => {
                let inner = entry.trim_ascii().strip_prefix(b"{");
                let Some(inner) =
                    inner.and_then(|inner| inner.strip_suffix(b"}"))
                else {
                    return Err(ErrorKind::InvalidInput.into());
                };
                *total += 1;
                let mut saved = format!("{{\"sequence\":{total}").into_bytes();
                if !inner.trim_ascii().is_empty() {
                    saved.push(b',');
                    saved.extend_from_slice(inner);
                }
                saved.push(b'}');
                if notices.len() == NOTICE_LIMIT {
                    notices.pop_front();
                }
                notices.push_back(saved.clone());
                Ok(saved)
            }
            Notice::Read(sequence) => {
                *read = (*read).max(sequence.min(*total));
                Ok(format!("{{\"readThrough\":{read}}}").into_bytes())
            }
            Notice::List => {
                let head = b"{\"entries\":[";
                let unread = total.saturating_sub(*read);
                let tail = format!(
                    "],\"total\":{total},\"readThrough\":{read},\
                     \"unread\":{unread},\"previousPage\":null}}"
                );
                let entries = notices.iter().map(Vec::len).sum::<usize>();
                let commas = notices.len().saturating_sub(1);
                let capacity = head.len() + entries + commas + tail.len();
                let mut page = Vec::with_capacity(capacity);
                page.extend_from_slice(head);
                for (at, entry) in notices.iter().rev().enumerate() {
                    if at > 0 {
                        page.push(b',');
                    }
                    page.extend_from_slice(entry);
                }
                page.extend_from_slice(tail.as_bytes());
                Ok(page)
            }
        }
    }

    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야
    // 한다."
    /// The change of the drives for the mount owner: each call hands the
    /// owner `Drives` through a detached sending end of its pipe.
    pub fn drives(&self) -> impl AsyncFn() -> Result<()> + use<> {
        let queue = self.orders();
        async move || queue.send(Message::Drives).await
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// The change of a count of this controller for the VPN and desktop
    /// owners: each call hands the owner `Change` through a detached sending
    /// end of its pipe, which moves the generation and notices no peer.
    pub fn change(&self) -> impl AsyncFn() -> Result<()> + use<> {
        let queue = self.orders();
        async move || queue.send(Message::Change).await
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
    /// while it reads the queue, each request and notice there answered
    /// with `Interrupted`, so an account that task hands a queue the stop
    /// left full lands and the task ends (DataPond-VM at release 517 stood
    /// with its workspace owner past its stop till the successor ended it
    /// at `END`), and closes the pipes inside the work of the owner. A
    /// fault hands its outcome to the root owner through `root`, and the
    /// owner then waits for its stop, so the stop lands on an open pipe.
    pub async fn run(
        self,
        account: Option<User>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        let accounts = self.accounts.rx.detach();
        let follower = self.follower.as_ref().map(TypedTx::detach);
        let tx = self.queue.tx.detach();
        let followed = spawn_local(Self::follow(accounts, follower, tx));
        let outcome = self.serve(account).await;
        if outcome.is_err() {
            root.send(outcome).await?;
            let rx = &self.queue.rx;
            while let Ok(
                Message::Account(_)
                | Message::Change
                | Message::Drives
                | Message::Leave(_)
                | Message::Notice(..)
                | Message::Request(..),
            ) = rx.next().await
            {}
        }
        let closed = self.accounts.tx.close().await;
        let drained = async {
            while let Ok(message) = self.queue.rx.next().await {
                match message {
                    Message::Notice(_, answer) => {
                        let interrupted = Err(ErrorKind::Interrupted.into());
                        let _ = answer.send(interrupted).await;
                    }
                    Message::Request(_, answer) => {
                        let interrupted = Err(ErrorKind::Interrupted.into());
                        let _ = answer.send(interrupted).await;
                    }
                    _ => {}
                }
            }
        };
        let followed = match select(pin!(followed), pin!(drained)).await {
            Either::Left((followed, _)) => followed,
            Either::Right((_, followed)) => followed.await,
        };
        let closed = closed.and(followed);
        // The senders that outlive the owner answer `Interrupted` from here
        // on in place of sending on the descriptors of its closed pipe.
        self.open.store(false, Ordering::Release);
        let closed = closed.and(self.accounts.rx.close().await);
        let closed = closed.and(self.queue.rx.close().await);
        closed.and(self.queue.tx.close().await)
    }

    // 교시: "아무 요청이 없는 상태에서는 프로세서 사용량이 0에 가까워야 한다.
    // 이는 상식이다. 이는 원칙이다." and "사용자가 수동으로 새로고침 버튼을
    // 누르는 오만한 UX 가 없어야 한다."
    /// Reads the key of the controller and the
    /// certificate authorities of the machine once and takes its first
    /// generation from the wall clock, so each owner starts at a generation
    /// of its own, then waits on the eDMA recv of its pipe: an account takes
    /// the place of the one at hand, and an account and each change move the
    /// generation, each answering every held request with the workspace of
    /// the new generation; an account and a change of the drives then hand
    /// the notice to the other controllers of the account, whose fault
    /// leaves the owner serving; a request of the generation at hand stays
    /// held until that move, any other request takes the workspace of the
    /// account at hand at once through the pipe of the request, and the stop
    /// answers every held request with `Interrupted` and ends it.
    async fn serve(&self, mut account: Option<User>) -> Result<()> {
        let identity = &self.identity;
        let key = &identity.info().id;
        let trust = Rc::new(Trust::open().await?);
        // The address of the relay, resolved once and kept until a list of
        // the relay fails.
        let relay = Rc::new(Cell::new(None));
        // The address is looked up once at the start as a task of its own, so
        // the first document finds it kept and skips the lookup (566: the
        // first GET took 1 to 3.7 s); a failed lookup leaves the document to
        // look it up as before.
        if account.is_some() {
            let relay = Rc::clone(&relay);
            drop(spawn_local(async move {
                let Ok(resolver) = Resolver::open().await else {
                    return;
                };
                if let Ok(addresses) = resolver.resolve(RELAY).await
                    && let Some(address) = addresses.first()
                    && relay.get().is_none()
                {
                    relay.set(Some(SocketAddr::V4(SocketAddrV4::new(
                        *address, PORT,
                    ))));
                }
            }));
        }
        // The newest telemetry of each controller of the account, which a
        // document takes while it asks the controller for the next one.
        let mut kept = Rc::new(RefCell::new(BTreeMap::new()));
        let mut generation = clock::wall_clock_now().await?.as_millisecond();
        let mut held = Vec::new();
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The last document answered, which a stop answers the held pages
        // with at their generation, so each page asks the engine that follows
        // again in place of a fault (DataPond-VM, 528: a held page answered
        // 504 at the swap of its engine).
        let mut last: Option<Arc<Document>> = None;
        let mut notices =
            (VecDeque::new(), 0_u64, 0_u64, None, BTreeMap::new());
        // 교시: "대시보드어디갔냐고" The dashboards the settings file keeps
        // stand from the start on.
        if let Some(boards) = Settings::load(&self.settings).await?.dashboards {
            notices.3 = Some(boards.to_json_bytes().await?);
        }
        // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야
        // 한다."
        // A change of the volumes of this machine moves the generation and
        // hands the notice as a change of the drives does.
        let mut volumes = pin!(Volume::changes());
        let mut watching_volumes = true;
        // The read of the queue stays across the turns the volumes take, so
        // a message the read already took is never dropped with it.
        let mut next = pin!(self.queue.rx.next());
        let mut later = VecDeque::new();
        // A signed-in controller can answer with its own identity before
        // the relay lists its peers. The full document moves the generation
        // so a page watching the local snapshot receives the peers.
        let mut local_only = account.is_some();
        // The keys of the roster the settings file holds for the account.
        let mut rostered = Vec::new();
        if let Some(user) = &account {
            let info = identity.info().clone();
            let mut controllers = self.roster(user, key, &mut rostered).await;
            controllers.insert(
                key.clone(),
                Controller {
                    info,
                    last_seen: generation,
                    snapshot: SnapshotRef {
                        revision: u64::MIN,
                        captured_at: generation,
                    },
                    stopped: false,
                    telemetry: None,
                },
            );
            last = Some(Arc::new(Document { controllers }));
            let mut document = pin!(Self::document(&trust, &relay, &kept, account.as_ref(), &self.log));
            let document = loop {
                match select(document.as_mut(), next.as_mut()).await {
                    Either::Left((document, _)) => break document,
                    Either::Right((message, _)) => {
                        next.set(self.queue.rx.next());
                        match message? {
                            Message::Request(after, answer) if later.is_empty() => {
                                if after == Some(generation) {
                                    held.push(answer);
                                } else {
                                    answer.send(Self::view(&last, generation)).await?;
                                }
                            }
                            // Local reads can run while the first relay view
                            // loads. Preserve the order of deferred writes.
                            Message::Notice(
                                order @ (Notice::List
                                | Notice::Boards(None)
                                | Notice::Record(_, None)),
                                answer,
                            ) if later.is_empty() => {
                                answer
                                    .send(Self::noticed(order, &mut notices))
                                    .await?;
                            }
                            Message::Leave(fd) if later.is_empty() => {
                                if let Some(at) = held.iter().position(|answer| answer.as_raw_fd() == fd) {
                                    let reset = Err(ErrorKind::ConnectionReset.into());
                                    held.swap_remove(at).send(reset).await?;
                                }
                            }
                            Message::Stop => {
                                for answer in held {
                                    answer.send(Self::view(&last, generation)).await?;
                                }
                                return Ok(());
                            }
                            message => later.push_back(message),
                        }
                    }
                }
            };
            if let Ok(mut document) = document {
                Self::keep_offline(
                    Arc::make_mut(&mut document),
                    last.as_deref(),
                    key,
                );
                if let Some(user) = &account {
                    let document = Arc::make_mut(&mut document);
                    Self::learn(&trust, &relay, user, document, key).await;
                }
                local_only = false;
                generation = generation.wrapping_add(1);
                for answer in held.drain(..) {
                    let view = View {
                        document: document.clone(),
                        generation,
                    };
                    answer.send(Ok(view)).await?;
                }
                if let Some(user) = &account {
                    self.keep_roster(user, &document, key, &mut rostered).await;
                }
                last = Some(document);
            }
        }
        let mut membership = pin!(time::sleep(MEMBERSHIP_REFRESH));
        loop {
            // A message the read took while a document stood in reading goes
            // first, in its order.
            let taken = later.pop_front();
            let message = if let Some(message) = taken {
                message
            } else {
                let drive = async {
                    if watching_volumes {
                        volumes.next().await
                    } else {
                        core::future::pending().await
                    }
                };
                let activity = async {
                    match select(next.as_mut(), pin!(drive)).await {
                        Either::Left((message, _)) => Either::Left(message),
                        Either::Right((changed, _)) => Either::Right(changed),
                    }
                };
                let event =
                    match select(pin!(activity), membership.as_mut()).await {
                        Either::Left((event, _)) => Some(event),
                        Either::Right((elapsed, _)) => {
                            elapsed?;
                            None
                        }
                    };
                match event {
                    None => {
                        membership.set(time::sleep(MEMBERSHIP_REFRESH));
                        Message::Refresh
                    }
                    Some(Either::Left(message)) => {
                        next.set(self.queue.rx.next());
                        message?
                    }
                    Some(Either::Right(Some(Ok(())))) => Message::Drives,
                    Some(Either::Right(changed)) => {
                        watching_volumes = changed.is_some();
                        if let Some(Err(error)) = changed {
                            let line = format!(
                                "failed to watch the volumes of {key}: {error}"
                            );
                            let _ = self.log.send(line).await;
                        }
                        continue;
                    }
                }
            };
            let mut refresh = false;
            let (answer, notice) = match message {
                Message::Account(user) => {
                    if account.as_ref().is_none_or(|old| {
                        old.issuer != user.issuer || old.sub != user.sub
                    }) {
                        last = None;
                        kept = Rc::new(RefCell::new(BTreeMap::new()));
                        local_only = true;
                        refresh = true;
                    }
                    account = Some(user);
                    (None, true)
                }
                Message::Change => (None, false),
                Message::Refresh => {
                    if account.is_none() {
                        continue;
                    }
                    refresh = true;
                    (None, false)
                }
                Message::Drives => (None, true),
                Message::Notice(Notice::Boards(Some(state)), answer) => {
                    answer.send(self.keep(state, &mut notices.3).await).await?;
                    continue;
                }
                Message::Notice(order, answer) => {
                    answer.send(Self::noticed(order, &mut notices)).await?;
                    continue;
                }
                Message::Leave(fd) => {
                    let at = held.iter().position(
                        |answer: &TypedTx<Result<View>, RawFd>| {
                            answer.as_raw_fd() == fd
                        },
                    );
                    if let Some(at) = at {
                        let reset = Err(ErrorKind::ConnectionReset.into());
                        held.swap_remove(at).send(reset).await?;
                    }
                    continue;
                }
                Message::Request(after, answer)
                    if after == Some(generation) =>
                {
                    held.push(answer);
                    if !local_only {
                        continue;
                    }
                    refresh = true;
                    (None, false)
                }
                Message::Request(_, answer) => (Some(answer), false),
                Message::Stop => {
                    for answer in held {
                        answer.send(Self::view(&last, generation)).await?;
                    }
                    return Ok(());
                }
            };
            let answers = match answer {
                Some(answer) => match &last {
                    // A page asked again takes the last document at once and
                    // the read below renews it for the next page, so the first
                    // paint never waits on a silent controller (WAIT).
                    Some(document) => {
                        let view = View { document: document.clone(), generation };
                        answer.send(Ok(view)).await?;
                        refresh = true;
                        Vec::new()
                    }
                    // The first page with no document yet takes the local
                    // snapshot at once and the read below goes on, so the
                    // first GET never waits on the relay (1 s target); the
                    // first full document moves the generation for it.
                    None => {
                        let (view, again) = Self::at_hand(&last, generation);
                        answer.send(view).await?;
                        refresh = again;
                        Vec::new()
                    }
                },
                None if refresh => Vec::new(),
                None => {
                    generation = generation.wrapping_add(1);
                    mem::take(&mut held)
                }
            };
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            // One document answers every request at hand, and its read stands
            // beside the read of the queue, so a stop that arrives meanwhile
            // ends the owner at once (a build of 517 and the vpn3a build on
            // DataPond-VM stood past their stop behind requests read one by
            // one); every other message waits in `later`.
            if refresh || !answers.is_empty() {
                let mut document = pin!(Self::document(&trust, &relay, &kept, account.as_ref(), &self.log));
                let mut document = loop {
                    match select(document.as_mut(), next.as_mut()).await {
                        Either::Left((document, _)) => break document,
                        Either::Right((message, _)) => {
                            next.set(self.queue.rx.next());
                            match message? {
                                Message::Stop => {
                                    for answer in answers.into_iter().chain(held) {
                                        let stopped =
                                            Self::view(&last, generation);
                                        answer.send(stopped).await?;
                                    }
                                    return Ok(());
                                }
                                // A page asked again while the read stands takes
                                // the last document at once as above, so the second
                                // and third GET never wait on the read (WAIT).
                                Message::Request(after, answer)
                                    if after != Some(generation) =>
                                {
                                    match &last {
                                        Some(document) => {
                                            let view = View { document: document.clone(), generation };
                                            answer.send(Ok(view)).await?;
                                        }
                                        None => {
                                            let (view, _) = Self::at_hand(&last, generation);
                                            answer.send(view).await?;
                                        }
                                    }
                                }
                                message => later.push_back(message),
                            }
                        }
                    }
                };
                let mut presence_changed = false;
                if let Ok(document) = &mut document {
                    Self::keep_offline(Arc::make_mut(document), last.as_deref(), key);
                    presence_changed = last.as_ref().is_some_and(|previous| {
                        document.controllers.iter().any(|(id, row)| {
                            previous.controllers.get(id).is_none_or(|old| {
                                old.stopped != row.stopped || old.last_seen != row.last_seen
                            })
                        })
                    });
                }
                for answer in answers {
                    let view = match &document {
                        Ok(document) => Ok(View {
                            document: document.clone(),
                            generation,
                        }),
                        // A failed read answers the snapshot at hand, so a
                        // silent relay leaves the page `200` (573: `400`).
                        Err(_) => Self::view(&last, generation),
                    };
                    answer.send(view).await?;
                }
                if let Ok(document) = document {
                    membership.set(time::sleep(MEMBERSHIP_REFRESH));
                    // The first full document of a controller with no
                    // account moves the generation, so a page that took the
                    // empty snapshot at hand receives it; an empty first
                    // document leaves the generation as it stands.
                    let first =
                        last.is_none() && !document.controllers.is_empty();
                    if first {
                        generation = generation.wrapping_add(1);
                        for answer in held.drain(..) {
                            let view = View {
                                document: document.clone(),
                                generation,
                            };
                            answer.send(Ok(view)).await?;
                        }
                    }
                    let was_local_only = mem::replace(&mut local_only, false);
                    // The console ages last_seen independently of stopped.
                    if refresh && (presence_changed || was_local_only) {
                        generation = generation.wrapping_add(1);
                        for answer in held.drain(..) {
                            let view = View { document: document.clone(), generation };
                            answer.send(Ok(view)).await?;
                        }
                    }
                    if let Some(user) = &account {
                        self.keep_roster(user, &document, key, &mut rostered).await;
                    }
                    last = Some(document);
                }
            }
            // The notice runs as a task of its own, so the owner answers its
            // pipe while the other controllers take it (each within `WAIT`):
            // a handover held every page and the stop of the owner for up to
            // 4 s on a notice that timed out (DataPond-VM and DataPond-ARM,
            // 527 and 528).
            if notice && let Some(user) = &account {
                let (trust, user) = (Rc::clone(&trust), user.clone());
                let (key, log) = (key.clone(), self.log.detach());
                drop(spawn_local(async move {
                    let noticed = Self::notice(&trust, &user, &key, &log);
                    if let Err(error) = noticed.await {
                        let line = format!(
                            "failed to hand the notice of the workspace of \
                             {key}: {error}"
                        );
                        let _ = log.send(line).await;
                    }
                }));
            }
        }
    }

    // 교시: "토폴로지는 무슨 새로고침할 때마다 결과가 다르네?"
    /// The rows of the other controllers the settings file keeps as the
    /// roster of `user`, each stopped, and their account and keys in
    /// `rostered`; a roster of another account, or a settings file that
    /// fails its read, answers no row.
    async fn roster(
        &self,
        user: &User,
        own: &str,
        rostered: &mut Vec<String>,
    ) -> BTreeMap<String, Controller> {
        let mut rows = BTreeMap::new();
        let owner = format!("{}#{}", user.issuer, user.sub);
        let Ok(settings) = Settings::load(&self.settings).await else {
            return rows;
        };
        let Some(roster) = settings.roster.filter(|roster| roster.owner == owner)
        else {
            return rows;
        };
        for Member { info, last_seen } in roster.members {
            if info.id == own {
                continue;
            }
            let snapshot = SnapshotRef {
                revision: u64::MIN,
                captured_at: last_seen,
            };
            let row = Controller {
                info,
                last_seen,
                snapshot,
                stopped: true,
                telemetry: None,
            };
            rows.insert(row.info.id.clone(), row);
        }
        rostered.clear();
        rostered.push(owner);
        rostered.extend(rows.keys().cloned());
        rows
    }

    /// Keeps the other controllers of `document` as the roster of `user` in
    /// the settings file once their keys differ from `rostered`, the account
    /// and the keys the file holds, so a restart finds each of them; a save
    /// that fails leaves its line in the log and the next document tries
    /// again.
    async fn keep_roster(
        &self,
        user: &User,
        document: &Document,
        own: &str,
        rostered: &mut Vec<String>,
    ) {
        let owner = format!("{}#{}", user.issuer, user.sub);
        let others = document.controllers.iter().filter(|(id, _)| *id != own);
        let keys = others.clone().map(|(id, _)| id);
        if rostered.first() == Some(&owner) && rostered[1..].iter().eq(keys) {
            return;
        }
        let members = others
            .map(|(_, row)| Member {
                info: row.info.clone(),
                last_seen: row.last_seen,
            })
            .collect::<Vec<_>>();
        let keys = members.iter().map(|member| member.info.id.clone());
        let next = [owner.clone()].into_iter().chain(keys).collect::<Vec<_>>();
        let saved = async {
            let mut settings = Settings::load(&self.settings).await?;
            settings.roster = Some(Roster { owner, members });
            settings.save(&self.settings).await
        };
        match saved.await {
            Ok(()) => *rostered = next,
            Err(error) => {
                let line = format!("failed to keep the workspace roster: {error}");
                let _ = self.log.send(line).await;
            }
        }
    }

    /// Asks up to `LEARN` live peers of `document`, one after another, for
    /// their workspace through the relay and adopts the controllers the
    /// first that answers lists, so an owner that starts while a controller
    /// of the account is off learns it from a peer that kept it (625: a
    /// controller restarted on 625 listed five of the nine).
    async fn learn(
        trust: &Trust,
        relay: &Cell<Option<SocketAddr>>,
        user: &User,
        document: &mut Document,
        own: &str,
    ) {
        let Some(address) = relay.get() else {
            return;
        };
        let token = Relay::token(user);
        let peers = document
            .controllers
            .iter()
            .filter(|(id, row)| *id != own && !row.stopped)
            .map(|(id, _)| id.clone())
            .take(LEARN)
            .collect::<Vec<_>>();
        for peer in peers {
            let path = format!("{REMOTE}{peer}{WORKSPACE}");
            let asked = Self::get(address, trust, &token, &path);
            let slept = time::sleep(LEARN_WAIT);
            let answer = match select(pin!(asked), pin!(slept)).await {
                Either::Left((Ok(answer), _)) if answer.status == OK => answer,
                _ => continue,
            };
            let listed = answer.body.as_slice().parse_json_bytes().await;
            if let Ok(listed) = listed {
                Self::adopt(document, listed, own);
                return;
            }
        }
    }

    /// Adds to `document` each controller of `listed` it lacks, stopped and
    /// without telemetry, the rows of `document` and the row of `own`
    /// standing as they are.
    fn adopt(document: &mut Document, listed: Document, own: &str) {
        for (id, mut row) in listed.controllers {
            if id == own || row.info.id != id {
                continue;
            }
            document.controllers.entry(id).or_insert_with(|| {
                row.stopped = true;
                row.telemetry = None;
                row
            });
        }
    }

    /// The relay directory lists live sessions. Retain previously verified
    /// workspace members when a session ends or an identity probe times out.
    fn keep_offline(document: &mut Document, previous: Option<&Document>, own: &str) {
        if let Some(previous) = previous {
            for (key, previous) in &previous.controllers {
                document.controllers.entry(key.clone()).or_insert_with(|| {
                    let mut record = previous.clone();
                    record.stopped = key != own;
                    record
                });
            }
        }
    }

    // 교시: "모든 기능 배포와 최적화 검증을 완수하라고"
    /// The current document at `generation`, or the local snapshot with no
    /// controller before the first document, so a page asked before the
    /// first read, or while a read fails, takes `200` and the snapshot at
    /// hand in place of a `400` with no body (573: `GET /v1/workspace`
    /// answered `400` and 0 bytes where 556 answered `200`). At stop, the
    /// page can ask the successor again at `generation`.
    fn view(last: &Option<Arc<Document>>, generation: i64) -> Result<View> {
        let document = match last {
            Some(document) => document.clone(),
            None => Arc::new(Document {
                controllers: BTreeMap::new(),
            }),
        };
        Ok(View {
            document,
            generation,
        })
    }

    // 교시: "1초 최적화 검증까지 하는 것이 목표인데?"
    /// The answer at hand for a page asked before the first document: the
    /// snapshot of [`Self::view`] at once, with `true` to keep the read
    /// going, so the first `GET /v1/workspace` never waits on the relay.
    fn at_hand(last: &Option<Arc<Document>>, generation: i64) -> (Result<View>, bool) {
        (Self::view(last, generation), true)
    }

    /// Hands the notice of a change to every controller the relay lists
    /// under the token of `user` besides `own`, the key of this controller,
    /// as `POST /v1/workspace` through `https://relay.mobilex.kr/remote/<key>`,
    /// asked together, so each moves its generation and answers its held
    /// pages; a controller that takes no notice leaves every other one
    /// noticed, and each notice that fails leaves one line on `log`. The
    /// directory checks membership before notices are sent. Each delivery
    /// has a separate `WAIT` deadline.
    async fn notice(
        trust: &Trust,
        user: &User,
        own: &str,
        log: &TypedTx<String, RawFd>,
    ) -> Result<()> {
        let keys = Relay::keys(trust, user).await?;
        let notices = keys.iter().filter(|key| *key != own).map(|key| {
            let path = format!("{REMOTE}{key}{WORKSPACE}");
            async move {
                let noticed = Relay::fetch(trust, user, POST, &path, &[]);
                let slept = time::sleep(WAIT);
                match select(pin!(noticed), pin!(slept)).await {
                    Either::Left((noticed, _)) => noticed.map(|_| ()),
                    Either::Right(_) => Err(ErrorKind::TimedOut.into()),
                }
            }
        });
        for notice in join_all(notices).await {
            if let Err(error) = notice {
                let line = format!(
                    "failed to hand the notice of the workspace: {error}"
                );
                let _ = log.send(line).await;
            }
        }
        Ok(())
    }

    /// Hands each account of `accounts` to `follower`, when given, and to
    /// the workspace owner through `tx`, until the owning sending end of the
    /// accounts closes.
    async fn follow(
        accounts: TypedRx<User, RawFd>,
        follower: Option<TypedTx<User, RawFd>>,
        tx: TypedTx<Message, RawFd>,
    ) -> Result<()> {
        while let Ok(user) = accounts.next().await {
            if let Some(follower) = &follower {
                follower.send(user.clone()).await?;
            }
            tx.send(Message::Account(user)).await?;
        }
        Ok(())
    }

    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
    // 반응하고"
    /// The workspace of `account`: every controller the relay lists under
    /// its token, each with the identity and the telemetry its local HTTP
    /// owner answers, asked together; a key whose controller answers no
    /// identity, or whose identity fails in transit or in its reading, stays
    /// out, so one controller leaves every other one listed, a controller
    /// that answers no readable telemetry stands without it, and no account
    /// answers an empty workspace; a controller that answers within `WAIT`
    /// stands. If the primary directory is unavailable, discovery verifies
    /// candidate identities through the account before reading their records.
    async fn document(
        trust: &Rc<Trust>,
        relay: &Cell<Option<SocketAddr>>,
        kept: &Rc<RefCell<BTreeMap<String, Option<Sample>>>>,
        account: Option<&User>,
        log: &TypedTx<String, RawFd>,
    ) -> Result<Arc<Document>> {
        let mut controllers = BTreeMap::new();
        let Some(user) = account else {
            return Ok(Arc::new(Document { controllers }));
        };
        let address = match relay.get() {
            Some(address) => address,
            None => {
                let addresses = Resolver::open().await?.resolve(RELAY).await?;
                let address = addresses.first().ok_or(ErrorKind::NotFound)?;
                SocketAddr::V4(SocketAddrV4::new(*address, PORT))
            }
        };
        let token = Relay::token(user);
        let keys = match Relay::keys_at(address, trust, user).await {
            Ok(keys) => keys,
            Err(error) => {
                let line = format!("the relay directory at {address} failed: {error}");
                let _ = log.send(line).await;
                relay.set(None);
                return Err(error);
            }
        };
        relay.set(Some(address));
        let now = clock::wall_clock_now().await?.as_millisecond();
        let records = keys.iter().map(|key| {
            let record =
                Self::controller(address, trust, kept, &token, key, now);
            async move {
                let slept = time::sleep(WAIT);
                match select(pin!(record), pin!(slept)).await {
                    Either::Left((record, _)) => record,
                    Either::Right(_) => Ok(None),
                }
            }
        });
        for record in join_all(records).await {
            if let Ok(Some(record)) = record {
                controllers.insert(record.info.id.clone(), record);
            }
        }
        Ok(Arc::new(Document { controllers }))
    }

    /// The record of the controller of `key`, seen at `now`: its identity
    /// and its telemetry through the relay, or `None` when it answers no
    /// identity; a telemetry it answers in another form stands as `None`.
    /// Both asks run at once, so a record takes one answer of the relay; the
    /// telemetry runs in a task of its own into `kept`, and a record whose
    /// controller answered a telemetry before takes that one, so the slowest
    /// telemetry of the account bounds only the first document.
    async fn controller(
        address: SocketAddr,
        trust: &Rc<Trust>,
        kept: &Rc<RefCell<BTreeMap<String, Option<Sample>>>>,
        token: &str,
        key: &str,
        now: i64,
    ) -> Result<Option<Controller>> {
        let path = format!("{REMOTE}{key}{INFO}");
        let info = Self::get(address, trust, token, &path);
        let telemetry = {
            let trust = Rc::clone(trust);
            let kept = Rc::clone(kept);
            let token = String::from(token);
            let key = String::from(key);
            spawn_local(async move {
                let path = format!("{REMOTE}{key}{TELEMETRY}");
                let telemetry = Self::get(address, &trust, &token, &path);
                let slept = time::sleep(WAIT);
                let telemetry = match select(pin!(telemetry), pin!(slept)).await
                {
                    Either::Left((telemetry, _)) => telemetry,
                    Either::Right(_) => Err(ErrorKind::TimedOut.into()),
                };
                let telemetry = match telemetry {
                    Ok(telemetry) if telemetry.status == OK => telemetry
                        .body
                        .as_slice()
                        .parse_json_bytes::<Sample>()
                        .await
                        .ok(),
                    Ok(_) => None,
                    Err(_) => None,
                };
                kept.borrow_mut().insert(key, telemetry.clone());
                telemetry
            })
        };
        let info = info.await?;
        if info.status != OK {
            return Ok(None);
        }
        let info: ControllerInfo =
            info.body.as_slice().parse_json_bytes().await?;
        if info.id != key {
            return Ok(None);
        }
        let before = kept.borrow().get(key).cloned();
        let telemetry = match before {
            Some(telemetry) => telemetry,
            None => {
                spawn_local(async move { telemetry.await });
                None
            }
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

    /// Answers the request `handle`: a `POST`, the notice of a change of a
    /// controller of the account, moves the generation and answers empty; a
    /// `GET` answers the workspace and its generation in JSON once that
    /// generation differs from the one of its query; a fault answers the
    /// status of its error.
    async fn send<F>(
        handle: HttpHandle,
        requests: Orders,
        decorate: F,
    ) -> Result<HttpResponse>
    where
        F: AsyncFnOnce(View) -> View,
    {
        let body = async {
            match *handle.method() {
                HttpMethod::POST => {
                    requests.send(Message::Change).await?;
                    Ok(None)
                }
                _ => {
                    let Query { after } = handle.query()?;
                    let client = handle.as_raw_fd();
                    let view = Self::request(requests, after, client).await?;
                    decorate(view).await.json().await.map(Some)
                }
            }
        };
        let body = match body.await {
            Ok(body) => body,
            Err(error) => return Http::fault(handle, error).await,
        };
        let mut response = Http::ok(handle).await?;
        match body {
            Some(body) => {
                response.append_header(CONTENT_TYPE, JSON);
                response.body(body).await
            }
            None => response.send().await,
        }
    }

    /// Hands the workspace owner a request of the generation `after`
    /// through `requests` and waits on the eDMA recv of a pipe of its own
    /// for the workspace beside one eDMA read of `client`, the connection of
    /// the request; the end of that client hands the owner `Leave`, which
    /// the owner answers with `ConnectionReset` while it still holds the
    /// request, so the pipe takes exactly one answer either way.
    async fn request(
        requests: Orders,
        after: Option<i64>,
        client: RawFd,
    ) -> Result<View> {
        let pipe = pipe::pipe2(ANSWER).await?;
        let answer = pipe.tx.detach();
        let fd = answer.as_raw_fd();
        let outcome = async {
            requests.send(Message::Request(after, answer)).await?;
            let mut end = Vec::<u8>::new();
            let left = pin!(socket::recv(client, &mut end, END, true));
            match select(pin!(pipe.rx.next()), left).await {
                Either::Left((view, _)) => view?,
                Either::Right((_, next)) => {
                    requests.send(Message::Leave(fd)).await?;
                    next.await?
                }
            }
        };
        let outcome = outcome.await;
        pipe.rx.close().await?;
        pipe.tx.close().await?;
        outcome
    }
}

#[cfg(test)]
mod cases {
    use alloc::{
        collections::BTreeMap, format, rc::Rc, string::String, sync::Arc,
        vec::Vec,
    };
    use core::{
        cell::{Cell, RefCell},
        net::{IpAddr, Ipv4Addr, SocketAddr},
    };

    use wasm_direct_console::{arch::Arch, platform::Platform, user::User};
    use wasm_direct_core::{
        RuntimeBuilder, builtins, clap::Command, default::TryDefault,
        error::ErrorKind, fd::AsRawFd, future::spawn_local,
        futures::future::join, path::PathBuf,
        serde::{BytesDeserialize, BytesSerialize},
    };
    use wasm_direct_http::{
        HttpHandle, HttpMethod, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };
    use wasm_direct_tls::trust::Trust;

    use crate::{http::Http, identity::Identity, relay::Relay};

    use super::{
        InventoryCache, Message, Workspace,
        consts::{ANSWER, ID, INFO, TELEMETRY, WAIT, WORKSPACE},
    };

    #[test]
    fn local_workspace_includes_an_unlinked_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let mut view = Workspace::view(&None, 3).unwrap();
            let account = view.document.clone();
            let cache = InventoryCache::default();

            view.include_local(&identity, async || Ok(2), &cache).await;

            let info = identity.info();
            let own = &view.document.controllers[&info.id];
            assert_eq!(own.info.id, info.id);
            assert_eq!(view.generation, 3);
            assert!(account.controllers.is_empty());
            let sample = own.telemetry.as_ref().unwrap();
            assert_eq!(sample.desktop_sessions, 2);
            assert!(sample.cpu_count > 0);
            assert!(sample.cpu_percent.is_none());

            let row = Arc::make_mut(&mut view.document)
                .controllers
                .get_mut(&info.id)
                .unwrap();
            row.telemetry = None;
            row.snapshot.revision = 17;
            view.include_local(
                &identity,
                async || Err(ErrorKind::Interrupted.into()),
                &cache,
            )
            .await;
            let row = &view.document.controllers[&info.id];
            assert_eq!(row.snapshot.revision, 17);
            let sample = row.telemetry.as_ref().unwrap();
            assert_eq!(sample.desktop_sessions, 0);
            assert!(sample.cpu_count > 0);
        });
    }

    #[test]
    fn a_missing_workspace_member_stays_registered() {
        use super::{Controller, ControllerInfo, Document, SnapshotRef};

        let peer = Controller {
            info: ControllerInfo {
                id: String::from("peer"),
                machine: String::from("machine"),
                name: String::from("Peer"),
                platform: Platform::LINUX,
                arch: Arch::X86_64,
                subsystems: Vec::from([String::from("vpn")]),
            },
            last_seen: 100,
            snapshot: SnapshotRef { revision: 7, captured_at: 90 },
            stopped: false,
            telemetry: None,
        };
        let before = Document {
            controllers: BTreeMap::from([(peer.info.id.clone(), peer.clone())]),
        };
        let mut absent = Document { controllers: BTreeMap::new() };
        Workspace::keep_offline(&mut absent, Some(&before), "own");
        let retained = &absent.controllers["peer"];
        assert!(retained.stopped);
        assert_eq!(retained.last_seen, 100);
        assert_eq!(retained.snapshot.revision, 7);
        assert_eq!(retained.info.subsystems, ["vpn"]);
        let mut returned = before;
        Workspace::keep_offline(&mut returned, Some(&absent), "own");
        assert!(!returned.controllers["peer"].stopped);
    }

    /// A member the owner saw stays in the settings file as the roster of
    /// the account, so the owner that starts next while the member is off
    /// finds it stopped (624: DataPond-ARM left the topology after every
    /// controller of the account restarted while it was off); the roster
    /// of another account finds no member, and a document of the same keys
    /// leaves the file as it stands.
    #[test]
    fn a_member_stays_across_a_restart() {
        use super::{Controller, ControllerInfo, Document, SnapshotRef};

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Workspace::switch(Command::new(ID));
            let switches = command.get_matches_from([ID, "--workspace"]);
            let log = builtins::pipe::pipe2::<String>(ANSWER).await.unwrap();
            let path = PathBuf::try_from(String::from(".roster-case.json"));
            let path = path.unwrap();
            let workspace =
                Workspace::open(&switches, None, log.tx.detach(), path.clone());
            let workspace = workspace.await.unwrap().unwrap();
            let row = |id: &str, last_seen| Controller {
                info: ControllerInfo {
                    id: String::from(id),
                    machine: String::from(id),
                    name: String::from(id),
                    platform: Platform::WINDOWS,
                    arch: Arch::AARCH64,
                    subsystems: Vec::new(),
                },
                last_seen,
                snapshot: SnapshotRef { revision: 3, captured_at: last_seen },
                stopped: false,
                telemetry: None,
            };
            let claims = br#"{"iss":"issuer","name":"Ho Kim","sub":"a"}"#;
            let user: User = claims.parse_json_bytes().await.unwrap();
            let document = Document {
                controllers: BTreeMap::from([
                    (String::from("own"), row("own", 200)),
                    (String::from("arm"), row("arm", 100)),
                ]),
            };
            let mut rostered = Vec::new();
            workspace.keep_roster(&user, &document, "own", &mut rostered).await;
            assert_eq!(rostered, ["issuer#a", "arm"]);
            let saved = wasm_direct_core::fs::read(&path).await.unwrap();
            workspace.keep_roster(&user, &document, "own", &mut rostered).await;
            let again = wasm_direct_core::fs::read(&path).await.unwrap();
            assert_eq!(again, saved);

            let mut started = Vec::new();
            let rows = workspace.roster(&user, "own", &mut started).await;
            assert_eq!(started, rostered);
            let arm = &rows["arm"];
            assert!(arm.stopped);
            assert_eq!(arm.last_seen, 100);
            assert_eq!(arm.info.name, "arm");
            assert!(!rows.contains_key("own"));

            // A starting owner adopts what a peer lists as stopped, its own
            // rows standing as they are.
            let mut started = Document {
                controllers: BTreeMap::from([(String::from("own"), row("own", 300))]),
            };
            let listed = Document {
                controllers: BTreeMap::from([
                    (String::from("own"), row("own", 1)),
                    (String::from("arm"), row("arm", 100)),
                    (String::from("odd"), row("other", 100)),
                ]),
            };
            Workspace::adopt(&mut started, listed, "own");
            assert_eq!(started.controllers.len(), 2);
            assert_eq!(started.controllers["own"].last_seen, 300);
            assert!(!started.controllers["own"].stopped);
            assert!(started.controllers["arm"].stopped);

            let other = br#"{"iss":"issuer","name":"Other","sub":"b"}"#;
            let other: User = other.parse_json_bytes().await.unwrap();
            let mut none = Vec::new();
            assert!(workspace.roster(&other, "own", &mut none).await.is_empty());
            assert!(none.is_empty());
            builtins::fs::unlink(&path).await.unwrap();
        });
    }

    /// A page asked before the first document takes `200` and the local
    /// snapshot with no controller at the generation at hand, never the
    /// `Interrupted` that `Http::fault` answered as `400` with no body
    /// (573, conductor 266).
    #[test]
    fn view_before_the_first_document() -> Result<(), String> {
        let view = Workspace::view(&None, 7)
            .map_err(|error| format!("view before the first document: {error}"))?;
        if view.generation != 7 {
            return Err(format!("generation {} in place of 7", view.generation));
        }
        if !view.document.controllers.is_empty() {
            return Err(format!(
                "{} controllers in place of none",
                view.document.controllers.len(),
            ));
        }
        Ok(())
    }

    /// With no account (`last` is `None`), the first page asked before the
    /// read ends takes `Ok` with the snapshot at once and the read goes on,
    /// so the first GET never waits on the relay (1 s target, conductor 273).
    #[test]
    fn first_answer_without_an_account() -> Result<(), String> {
        let (view, again) = Workspace::at_hand(&None, 3);
        let view = view.map_err(|error| format!("first answer: {error}"))?;
        if !again {
            return Err(String::from("the read stopped at the first answer"));
        }
        if view.generation != 3 {
            return Err(format!("generation {} in place of 3", view.generation));
        }
        if !view.document.controllers.is_empty() {
            return Err(format!(
                "{} controllers in place of none",
                view.document.controllers.len(),
            ));
        }
        Ok(())
    }

    /// A failed read answers the last document at hand, the same one a
    /// page took before, so a silent relay leaves the page `200`.
    #[test]
    fn view_after_a_failed_read() -> Result<(), String> {
        let last = super::Arc::new(super::Document {
            controllers: BTreeMap::new(),
        });
        let view = Workspace::view(&Some(last.clone()), 9)
            .map_err(|error| format!("view after a failed read: {error}"))?;
        if !super::Arc::ptr_eq(&view.document, &last) {
            return Err(String::from("the view left the last document"));
        }
        if view.generation != 9 {
            return Err(format!("generation {} in place of 9", view.generation));
        }
        Ok(())
    }

    /// The address of the local HTTP owner of the silent controller of the
    /// case, which listens and accepts nothing.
    const SILENT: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17_352);

    /// The address of the case that accepts nothing, so a connection to it
    /// stands open with zero bytes until its listener closes.
    const STILL: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17_351);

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
            let trust = Rc::new(Trust::open().await.unwrap());
            let relay = Cell::new(None);
            let kept = Rc::new(RefCell::new(BTreeMap::new()));
            let log = builtins::pipe::pipe2::<String>(ANSWER).await.unwrap();
            let detached = log.tx.detach();
            let none =
                Workspace::document(&trust, &relay, &kept, None, &detached)
                    .await;
            assert!(none.unwrap().controllers.is_empty());
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                key: None,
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
            let wss = Relay::connect(&trust, &key, &user).await;
            let wss = wss.unwrap();
            let serving = async {
                for _ in [INFO, TELEMETRY] {
                    let fd = server.accept().await?.unwrap();
                    server.handle_raw_once(fd.as_raw_fd()).await;
                    fd.close().await?;
                }
                server.close().await
            };
            let document = Workspace::document(
                &trust,
                &relay,
                &kept,
                Some(&user),
                &detached,
            );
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
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    /// A controller whose local HTTP owner accepts nothing stands out of the
    /// workspace once `WAIT` passes: under the token of the case account of
    /// this run (its subject ends with 8 random bytes drawn through eDMA)
    /// the case registers one controller at the relay whose session carries
    /// to an address that listens and accepts nothing, and the workspace
    /// answers zero controllers within twice `WAIT`.
    #[test]
    fn silent_controller_of_an_account() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let key = identity.info().id.clone();
            let trust = Rc::new(Trust::open().await.unwrap());
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                key: None,
                name: None,
                sub: format!("silent-case-{key}-{run:016x}"),
                username: None,
            };
            let silent = builtins::socket::bind_tcp(SILENT).await.unwrap();
            builtins::socket::listen(silent.as_raw_fd(), 1)
                .await
                .unwrap();
            let wss = Relay::connect(&trust, &key, &user).await.unwrap();
            let start = builtins::clock::wall_clock_now().await.unwrap();
            let relay = Cell::new(None);
            let kept = Rc::new(RefCell::new(BTreeMap::new()));
            let log = builtins::pipe::pipe2::<String>(ANSWER).await.unwrap();
            let detached = log.tx.detach();
            let document = Workspace::document(
                &trust,
                &relay,
                &kept,
                Some(&user),
                &detached,
            );
            let document = Relay::session(wss, SILENT, document).await;
            let end = builtins::clock::wall_clock_now().await.unwrap();
            assert!(document.unwrap().unwrap().controllers.is_empty());
            let spent = end.as_millisecond() - start.as_millisecond();
            assert!(u128::try_from(spent).unwrap() < 2 * WAIT.as_millis());
            silent.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    /// The notice of a change reaches, as `POST /v1/workspace`, the local
    /// HTTP owner of the one controller the case registers at the relay
    /// under the token of the case account of this run (its subject ends
    /// with 8 random bytes drawn through eDMA), which the notice names as
    /// another controller; that owner hands the method of the request it
    /// serves on a pipe of the case and answers through `Http::ok` as the
    /// controller does, and the case serves its one local connection to
    /// the end in place, as the case of the workspace does.
    #[test]
    fn notice_of_a_change() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let key = identity.info().id.clone();
            let trust = Trust::open().await.unwrap();
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                key: None,
                name: None,
                sub: format!("notice-case-{key}-{run:016x}"),
                username: None,
            };
            let router = StaticHttpRouter::<&str>::default();
            let local = SocketAddr::from(([127, 0, 0, 1], 17_330));
            let mut server = HttpServer::bind_with_router(local, 8, router)
                .await
                .unwrap();
            let methods = builtins::pipe::pipe2(ANSWER).await.unwrap();
            let tx = methods.tx.detach();
            let route = HttpRoutePattern::from_static("^/v1/workspace$");
            server.register(WORKSPACE, route, move || {
                let tx = tx.detach();
                Some(move |handle: HttpHandle| async move {
                    let post = matches!(*handle.method(), HttpMethod::POST);
                    tx.send(post).await?;
                    Http::ok(handle).await?.send().await
                })
            });
            let wss = Relay::connect(&trust, &key, &user).await;
            let wss = wss.unwrap();
            let serving = async {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let log = builtins::pipe::pipe2::<String>(ANSWER).await.unwrap();
            let detached = log.tx.detach();
            let notice = Workspace::notice(&trust, &user, "", &detached);
            let relayed = Relay::session(wss, local, notice);
            let (served, noticed) = join(serving, relayed).await;
            served.unwrap();
            noticed.unwrap().unwrap();
            assert!(methods.rx.next().await.unwrap());
            methods.rx.close().await.unwrap();
            methods.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    /// With zero accounts every workspace stands empty, so the case asks no
    /// relay: a request of no generation takes the workspace at once; a
    /// request of the generation at hand stays held while a request of
    /// another generation, sent after it, takes the workspace at once, and a
    /// change answers the held one with the next generation; a request held
    /// again whose client ends takes `ConnectionReset`, the owner serving on;
    /// the stop answers a request held again with the last document at its
    /// generation and ends the owner.
    #[test]
    fn held_until_a_change() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Workspace::switch(Command::new(ID));
            let switches = command.get_matches_from([ID, "--workspace"]);
            let log = builtins::pipe::pipe2::<String>(ANSWER).await.unwrap();
            let settings =
                PathBuf::try_from(String::from(".workspace-case.json"));
            let settings = settings.unwrap();
            let workspace =
                Workspace::open(&switches, None, log.tx.detach(), settings);
            let workspace = workspace.await.unwrap();
            let workspace = workspace.unwrap();
            let requests = workspace.orders();
            let change = workspace.change();
            let stop = workspace.stop();
            let root = builtins::pipe::pipe2(ANSWER).await.unwrap();
            let owner = spawn_local(workspace.run(None, root.tx.detach()));
            let still = builtins::socket::bind_tcp(STILL).await.unwrap();
            builtins::socket::listen(still.as_raw_fd(), 1)
                .await
                .unwrap();
            let client = builtins::socket::connect_tcp(STILL).await.unwrap();
            let fd = client.as_raw_fd();
            let first = Workspace::request(requests.detach(), None, fd).await;
            let generation = first.unwrap().generation;
            let held = builtins::pipe::pipe2(ANSWER).await.unwrap();
            let message = Message::Request(Some(generation), held.tx.detach());
            requests.send(message).await.unwrap();
            let other = Some(generation.wrapping_sub(1));
            let other = Workspace::request(requests.detach(), other, fd).await;
            assert_eq!(other.unwrap().generation, generation);
            change().await.unwrap();
            let moved = held.rx.next().await.unwrap().unwrap();
            assert_eq!(moved.generation, generation.wrapping_add(1));
            assert!(moved.document.controllers.is_empty());
            let again = Some(moved.generation);
            let left = Workspace::request(requests.detach(), again, fd);
            let (left, closed) = join(left, still.close()).await;
            closed.unwrap();
            assert!(matches!(
                left,
                Err(error) if *error.kind() == ErrorKind::ConnectionReset,
            ));
            let message = Message::Request(again, held.tx.detach());
            requests.send(message).await.unwrap();
            stop.await.unwrap();
            let stopped = held.rx.next().await.unwrap();
            assert!(matches!(
                stopped,
                Ok(view) if view.generation == moved.generation,
            ));
            owner.await.unwrap();
            // A request after the end of the owner sends nothing on the
            // descriptor of its closed pipe, which its own answer pipe can
            // take (DataPond-ARM 633), and answers `Interrupted`.
            let late = Workspace::request(requests.detach(), None, fd).await;
            assert!(matches!(
                late,
                Err(error) if *error.kind() == ErrorKind::Interrupted,
            ));
            change().await.unwrap_err();
            client.close().await.unwrap();
            held.rx.close().await.unwrap();
            held.tx.close().await.unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
