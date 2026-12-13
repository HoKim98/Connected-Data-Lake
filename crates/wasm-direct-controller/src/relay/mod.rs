//! The relay registration of the controller.

mod consts;
#[cfg(feature = "workspace")]
mod directory;

use alloc::{
    boxed::Box, collections::BTreeMap, format, rc::Rc, string::String,
    vec::Vec,
};
use core::{
    cell::Cell,
    convert::Infallible,
    mem,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::{Pin, pin},
    str,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};

use wasm_direct_console::user::User;
#[cfg(any(feature = "workspace", test))]
use wasm_direct_core::serde::BytesDeserialize;
use wasm_direct_core::{
    builtins::{clock, pipe, socket, time},
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{Error, ErrorKind},
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::future::{Either, Fuse, FusedFuture, FutureExt, join, select},
    pipe::{TypedPipe2, TypedRx, TypedTx},
    primitive::U64Primitive,
    result::Result,
};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::wire::{HttpRequest, ResponseDecoder};
use wasm_direct_tls::{
    response::Response,
    trust::Trust,
    wss::{Wss, receiver::Receiver, sender::Sender},
};

use crate::{account::Account, identity::Identity};

use self::consts::{
    ADMIT_WAIT, ANSWER, AUTHORIZATION, BEARER, CHUNK, CHUNKS, CLOSE, CONNECT,
    CONNECT_SPAN, CONSOLE, CREDIT, DATA, ENDED, ENV, GATE, GATES,
    HANDSHAKE_BACKSTOP, HANDSHAKE_DOUBLINGS, HANDSHAKE_SPAN, HEADER, HEX, ID, LINE,
    LOCAL, LOOPBACK_WAIT,
    LOOPBACK_WRITE_WAIT, ONE, OPEN, PATH, PORT, QUEUE, RELAY, RETRY, SILENCE,
    SILENCE_SPAN, SPACE, SUBJECT, TURN, VERIFIED,
};
#[cfg(feature = "workspace")]
use self::consts::{
    LISTED, LISTED_MISSES, LISTED_WAIT,
    directory::{DIRECTORY, GET, INFO},
};
#[cfg(any(feature = "workspace", test))]
use self::consts::{NOT_FOUND, OK};

#[cfg(any(feature = "workspace", test))]
enum RegistrationCheck {
    Directory(u16),
    Unlisted,
    Route(u16),
}

#[cfg(any(feature = "workspace", test))]
impl RegistrationCheck {
    fn outcome(&self, misses: u32) -> (u32, String) {
        match *self {
            Self::Unlisted => (misses + 1, "directory omitted the key".into()),
            Self::Route(NOT_FOUND) => {
                (misses + 1, "relay returned HTTP 404 for the key".into())
            }
            Self::Route(OK) => (0, "relay forwarded the key".into()),
            Self::Route(status) => {
                (misses, format!("route answered HTTP {status}"))
            }
            Self::Directory(status) => {
                (misses, format!("directory answered HTTP {status}"))
            }
        }
    }
}

/// The requests a session of the relay carries to the local HTTP owner.
#[derive(Clone, Copy)]
enum Kind<'a> {
    /// Every request: the session of the key of the account.
    Key,
    /// The request lines of `GATES` alone: the session of the gate of the
    /// account.
    Gate,
    // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
    /// Each request whose `CONSOLE` header names an access token that the
    /// userinfo endpoint of the issuer of the account answers for its
    /// subject: the session of the subject of the account, the token the
    /// console names at the relay without a local controller.
    Console(&'a User),
}

/// A successful chunk send returns its buffer, and a stream finish returns
/// `None`.
type Answer = Result<Option<Vec<u8>>>;

/// A message to the relay owner.
enum Message {
    /// A new account of a sign-in, from the task that follows the pipe of
    /// the accounts; it ends the session of the account at hand.
    Account(User),
    /// The bytes of the local answer of a stream, beside the sending end of
    /// the pipe that takes the outcome of their packet.
    Answer(u64, Vec<u8>, TypedTx<Answer, RawFd>),
    /// The end of the receiving half of the session: the closing frame of
    /// the relay or the fault of its read.
    End(Result<()>),
    /// The end of the local answer of a stream, beside the sending end of
    /// the pipe that takes the outcome once the stream left the table, so
    /// its descriptor closes after the last chunk of the relay reached it.
    Finish(u64, TypedTx<Answer, RawFd>),
    /// A packet of the relay: its kind, the identifier of its stream and its
    /// payload.
    Packet(Vec<u8>),
    /// The payload of a ping of the relay, for its pong.
    Ping(Vec<u8>),
    /// The end of the wait of `RETRY` after a session that failed.
    Retry,
    /// The stop of the root owner, which ends the session and the owner, or
    /// the end of the work beside the session of `Relay::session`, which
    /// ends the session.
    Stop,
}

/// The count of the words of the relay every session of this process took
/// (`Relay::heard`), read across the threads of the process.
static HEARD: AtomicU64 = AtomicU64::new(0);

// 교시: "결함은 늘 우리 코드 탓" The session of the key of data-pond-ubuntu
// arm64 stood gone from 2026-12-11 09:28 KST on under the 642 executable
// (the relay answered 404 for the key and listed it under neither token of
// the account while the console and gate sessions of the account and both
// sessions of its linked account stood registered and heard), and no line
// came: the watch of the controller read `HEARD`, which the sessions beside
// the key kept counting.
/// The count of the words of the relay the session of the key of the
/// account took (`Relay::keyed`), read across the threads of the process.
static KEYED: AtomicU64 = AtomicU64::new(0);

/// Set while the owner holds the sessions of an account (`Relay::relayed`).
static RELAYING: AtomicBool = AtomicBool::new(false);

/// The answer chunk of a stream that waits for its credit.
struct Pending {
    answer: TypedTx<Answer, RawFd>,
    bytes: Vec<u8>,
}

/// A stream of the relay tunnel on its local connection.
struct Stream {
    credits: usize,
    /// The local connection while it takes the request; `None` once a send
    /// to it failed, the local HTTP owner having answered and closed ahead
    /// of the rest of the body.
    fd: Option<RawFd>,
    pending: Option<Pending>,
}

// 교시: "이후, 해당 컨트롤러는 콘솔의 릴레이 서버에 등록된다. 릴레이 서버는
// https://relay.mobilex.kr/local/<key> WS endpoint 를 가진다. token 이
// 일치하면 동일한 사용자 접근으로 간주한다. 여기서 key 값은 컨트롤러의 UUID 를
// 사용한다." and "로컬 컨트롤러가 아닌 https://relay.mobilex.kr/remote/<key> 로
// 백엔드 접근한다." and "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업
// 큐를 구성해 처리해야 한다." and "Clap CLI 명령인자(환경변수도 지원) 로
// 명시적으로 특정 서브시스템만 활성화하는 방식으로 각 에이전트가 절대 충돌할
// 일이 없도록 구현할 수 있다."
/// The relay owner of the controller: it registers the controller at
/// `wss://relay.mobilex.kr/local/<key>` under the token of its account, the
/// issuer and the subject of the sign-in, with the UUID of the controller as
/// its key, and carries each stream the relay opens from
/// `https://relay.mobilex.kr/remote/<key>/...` to the local HTTP owner and
/// its answer back. One owner holds the sending half of the WebSocket and
/// waits on the eDMA recv of one pipe for every event: the new accounts a
/// task of its own takes from the pipe of the accounts, the packets and the
/// end of the receiving half, the answers of the streams, each running as a
/// task of its own on its local connection, and the end of the wait after a
/// failed session, a task of its own too, so every eDMA work of the relay
/// runs to its completion. A new sign-in ends the session of the account at
/// hand through its closing frame and opens the session of the new account,
/// which leaves on the pipe of the owner that follows the account, when one
/// does, once its first session stands; a session for each other account
/// the controller stands registered to stands beside it. The switch `--relay`
/// turns it on; between the heartbeats of the relay it waits on its pipes, so
/// the scheduler gives it zero CPU, and its stop on the pipe of the owner ends
/// the session at hand through its closing frame and then the owner.
pub struct Relay {
    accounts: TypedPipe2<User>,
    follower: Option<TypedTx<User, RawFd>>,
    log: TypedTx<String, RawFd>,
    queue: TypedPipe2<Message>,
}

/// Runs the registrations and their loopback sockets on one I/O runtime.
#[cfg(all(windows, target_arch = "aarch64"))]
struct Worker {
    relay: Relay,
    account: Option<User>,
    links: Vec<User>,
    root: TypedTx<Result<()>, RawFd>,
    done: TypedTx<Result<()>>,
}

impl Relay {
    /// Adds the switch `--relay` of the subsystem, also taken from its
    /// environment value `WASM_DIRECT_CONTROLLER_RELAY`, to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        command.arg(switch)
    }

    // 교시: "WS 세션이 하나라도 살아있고, 사용자가 컨트롤러가 없는 환경에서
    // 콘솔에 로그인한 경우, 설치 안내 화면이 아니라 대시보드로 안내하고"
    /// Opens the pipes of the accounts and of the relay owner through one
    /// eDMA work each when the switch stands in `switches`, else answers
    /// `None`; each new account of its pipe also leaves on `follower`, the
    /// sending end of the pipe of the owner that follows the account, when
    /// given, once the first session of that account stands; the owner hands
    /// each line of its faults to the log owner through `log`.
    pub async fn open(
        switches: &ArgMatches,
        follower: Option<TypedTx<User, RawFd>>,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let accounts = pipe::pipe2(QUEUE).await?;
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self {
            accounts,
            follower,
            log,
            queue,
        }))
    }

    /// Answers a detached sending end of the pipe that takes each new
    /// account of a sign-in.
    pub fn accounts(&self) -> TypedTx<User, RawFd> {
        self.accounts.tx.detach()
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// The stop of the owner for the root owner: it hands the owner `Stop`
    /// through a detached sending end of its pipe, which ends `run`.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(Message::Stop).await }
    }

    /// Spawns the task that follows the pipe of the accounts and keeps the
    /// controller registered under `account`, the account of the last
    /// sign-in, and then under each new account, beside `links`, the other
    /// accounts the controller stands registered to, until its stop; then
    /// closes
    /// the owning sending end of the accounts, which ends that task, awaits
    /// its end and closes the pipes inside the work of the owner. A fault
    /// hands its outcome to the root owner through `root`, and the owner
    /// then waits for its stop, so the stop lands on an open pipe.
    pub async fn run(
        self,
        account: Option<User>,
        links: Vec<User>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        #[cfg(all(windows, target_arch = "aarch64"))]
        {
            // Sharing the HTTP listener's runtime left an outbound loopback
            // connect pending while the session continued receiving requests.
            // Open and drive the relay sockets on the worker from the start.
            let result = self.run_on_worker(account, links, root).await;
            if let Err(error) = result {
                return root.send(Err(error)).await;
            }
            Ok(())
        }
        #[cfg(not(all(windows, target_arch = "aarch64")))]
        self.run_on_thread(account, links, root).await
    }

    #[cfg(all(windows, target_arch = "aarch64"))]
    async fn run_on_worker(
        self,
        account: Option<User>,
        links: Vec<User>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        use wasm_direct_core::{
            RuntimeBuilder, default::TryDefault, thread::pool::PoolBuilder,
        };

        let builder = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: 1,
            rt: RuntimeBuilder::try_default()?,
        };
        let worker = builder.build(Self::worker).await?;
        let done = pipe::pipe2(ANSWER).await?;
        let work = Worker {
            relay: self,
            account,
            links,
            root,
            done: done.tx,
        };
        let result = match worker.send(work).await {
            Ok(()) => done.rx.next().await.and_then(core::convert::identity),
            Err(error) => Err(error),
        };
        result.and(done.rx.close().await)
    }

    #[cfg(all(windows, target_arch = "aarch64"))]
    async fn worker(
        args: wasm_direct_core::thread::pool::ThreadArgs<Worker>,
    ) -> Result<()> {
        let Worker {
            relay,
            account,
            links,
            root,
            done,
        } = args.signal.next().await?;
        let result = relay.run_on_thread(account, links, root).await;
        let sent = done.send(result).await;
        sent.and(done.close().await)
    }

    async fn run_on_thread(
        self,
        account: Option<User>,
        links: Vec<User>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        let accounts = self.accounts.rx.detach();
        let tx = self.queue.tx.detach();
        let followed = spawn_local(Self::follow(accounts, tx));
        let outcome = self.serve(account, links).await;
        if outcome.is_err() {
            root.send(outcome).await?;
            let rx = &self.queue.rx;
            while !matches!(rx.next().await, Ok(Message::Stop) | Err(_)) {}
        }
        let closed = self.accounts.tx.close().await;
        let closed = closed.and(followed.await);
        let closed = closed.and(self.accounts.rx.close().await);
        let closed = closed.and(self.queue.rx.close().await);
        closed.and(self.queue.tx.close().await)
    }

    /// Reads the key of the controller and the certificate
    /// authorities of the machine once, then holds one session for the
    /// account at hand: a session the relay closes opens again at once, a
    /// failed one after `RETRY` or the next account, a new account ends the
    /// session at hand and opens its own, and the stop ends the session at
    /// hand and answers the outcome of its end. The first session that
    /// stands for each account, the one of the start included, hands that
    /// account to the follower, so the follower learns that the relay
    /// lists this controller under it; a session that opens again hands
    /// nothing. An account that holds its key registers under that key and,
    /// beside it, under the gate of the account, whose session ends with the
    /// session of the key, and under the subject of the account, the token
    /// the console names without a local controller, whose session opens a
    /// stream only for a request whose access token `admit` verifies; each
    /// of `links` registers beside them through `linked`, and a new account
    /// keeps the one it replaces among `links`, the way the account owner
    /// keeps it.
    async fn serve(
        &self,
        account: Option<User>,
        mut links: Vec<User>,
    ) -> Result<()> {
        let identity = Identity::read().await?;
        let key = &identity.info().id;
        let trust = Trust::open().await?;
        let queue = &self.queue;
        // One handshake of the owner runs at a time: the TLS computation of
        // each fills the one thread of the owner under TCG, so the console
        // and gate handshakes that ran beside the key one ran out of 60 and
        // 120 s on every round while the key one alone took 26 s
        // (DataPond-ARM 633), and the bound of each starts at its turn.
        let turn = Cell::new(false);
        // 교시: "결함은 늘 우리 코드 탓" The bounds of the registrations and
        // of a silent session follow the connect and handshake this machine
        // took (ubuntu-arm64 636: TLS to the relay at p50 600 ms against
        // 31 ms on x64, nine sessions ended as timed out in 88 minutes).
        let pace = Pace::default();
        let mut hand = true;
        let mut user = match account {
            Some(user) => Some(user),
            None => Self::wait(&queue.rx, None, &mut hand).await?,
        };
        let mut stopped = false;
        while let Some(at) = user {
            RELAYING.store(true, Ordering::Release);
            let stood = at.clone();
            let mut switched = None;
            // 교시: "엔티티가 사라지지 않고 새로고침마다 같게"
            // The sessions beside the key stand while the registration of
            // the key opens again, so a relay that never answers the
            // handshake of the key leaves the machine reachable through the
            // console (DataPond-ARM 630: the key registration timed out
            // every 80 s from 02:14Z on while the console, gate and linked
            // sessions never opened, so the console found it red).
            let primary = async {
                // The registration of the key takes `SILENCE` at most, as
                // each registration beside it does, so a handshake the relay
                // never answers ends as timed out and opens again after
                // `RETRY` (data-pond-ubuntu and DataPond-ARM 629: after the
                // session of the key ended, no line came for over an hour
                // and the relay listed neither machine).
                let timeouts = Cell::new(0);
                // 교시: "재등록 중에도 앞 세션을 유지" A session of the key that
                // ends registers again at once inside this work, so the
                // console, gate and linked sessions beside it stand through
                // the new registration in place of ending with it
                // (ubuntu-arm64 636: each end of the key session dropped
                // every session beside it, and the relay answered 000 and
                // 404 until all of them registered again after `RETRY`).
                loop {
                    let wss = Self::persist(
                        async || {
                            let bound =
                                Self::handshake_bound(timeouts.get(), &pace);
                            let token = Self::token(&at);
                            let connected = Self::register(
                                &trust,
                                key,
                                &token,
                                Some(bound),
                                Some(&pace),
                                Some(&self.log),
                            );
                            let backstop = bound * HANDSHAKE_BACKSTOP;
                            let handshake = Self::bounded_handshake(
                                connected, backstop, &timeouts, &pace,
                            );
                            Self::in_turn(&turn, handshake).await
                        },
                        async |error| {
                            let line = format!(
                                "the relay session of {key} ended: {error}"
                            );
                            Self::note(Some(&self.log), line);
                            spawn_local(Self::retry(queue.tx.detach()));
                            let next =
                                Self::wait(&queue.rx, Some(at.clone()), &mut hand)
                                    .await?;
                            match next {
                                Some(next) if Self::same(&next, &at) => Ok(true),
                                Some(next) => {
                                    switched = Some(next);
                                    Ok(false)
                                }
                                None => {
                                    stopped = true;
                                    Ok(false)
                                }
                            }
                        },
                    )
                    .await?;
                    let Some((wss, _address)) = wss else {
                        return Ok(switched.take());
                    };
                    // The registration of the key leaves its line as its
                    // end does, so a session of the key the log never
                    // names stands told apart from one that ended (642).
                    let line = format!("the relay session of {key} stands");
                    Self::note(Some(&self.log), line);
                    // 교시: "결함은 늘 우리 코드 탓" The key session waited
                    // on the hand of its account to the workspace owner,
                    // which hands it on to the VPN owner, ahead of carrying
                    // its first word, so a follower that took nothing held
                    // the key off the relay (data-pond-ubuntu arm64 643,
                    // 2026-12-11 10:40:45 KST: "the relay session ...
                    // stands", then no word of the key for 16 minutes until
                    // the watch ended the controller, whose relay owner then
                    // stood past its stop). The hand now runs in a task of
                    // its own beside the session.
                    if mem::take(&mut hand)
                        && let Some(follower) = &self.follower
                    {
                        let (follower, at) = (follower.detach(), at.clone());
                        spawn_local(async move {
                            let _ = follower.send(at).await;
                        });
                    }
                    // 교시: "결함은 늘 우리 코드 탓" The relay answered 404
                    // for the key of data-pond-ubuntu arm64 from 2026-12-11
                    // 07:45 KST on while its session of the key stood
                    // established and heard every heartbeat, so no end came
                    // and no registration opened again (641). The session
                    // now reads the directory of the relay and ends to
                    // register again once the key stands unlisted.
                    let unlisted = cfg_select! {
                        feature = "workspace" => Self::unlisted(
                            _address, &trust, &at, key, &self.log,
                        ),
                        _ => core::future::pending(),
                    };
                    let carried = Self::carry(
                        wss,
                        LOCAL,
                        queue,
                        Kind::Key,
                        &mut stopped,
                        Some(&self.log),
                        pace.silence(),
                        unlisted,
                    )
                    .await;
                    let error: Error = match carried {
                        Ok(None) if !stopped => ErrorKind::ConnectionReset.into(),
                        Err(error) if !stopped => error,
                        carried => return carried,
                    };
                    let line = format!(
                        "the relay session of {key} ended: {error}; it registers \
                         again while the sessions beside it stand"
                    );
                    Self::note(Some(&self.log), line);
                    spawn_local(Self::again(queue.tx.detach()));
                    match Self::wait(&queue.rx, Some(at.clone()), &mut hand)
                        .await?
                    {
                        Some(next) if Self::same(&next, &at) => {}
                        Some(next) => return Ok(Some(next)),
                        None => {
                            stopped = true;
                            return Ok(None);
                        }
                    }
                }
            };
            let carried = self.linked(
                &trust, &turn, &pace, key, &at, &links, primary,
            );
            let carried = carried.await;
            if stopped {
                return carried.map(drop);
            }
            user = match carried {
                Ok(Some(next)) => {
                    hand = true;
                    Some(next)
                }
                Ok(None) => Some(at),
                Err(error) => {
                    let line =
                        format!("the relay session of {key} ended: {error}");
                    Self::note(Some(&self.log), line);
                    spawn_local(Self::retry(queue.tx.detach()));
                    Self::wait(&queue.rx, Some(at), &mut hand).await?
                }
            };
            // 교시: "두 관계는 다대다 관계이자 독립이다."
            if let Some(next) = &user
                && (next.issuer != stood.issuer || next.sub != stood.sub)
            {
                links.retain(|link| {
                    link.issuer != next.issuer || link.sub != next.sub
                });
                links.push(stood);
            }
        }
        RELAYING.store(false, Ordering::Release);
        Ok(())
    }

    /// Carries the primary session beside its console and gate sessions
    /// and the two sessions of each linked account.
    async fn linked<T>(
        &self,
        trust: &Trust,
        turn: &Cell<bool>,
        pace: &Pace,
        key: &str,
        account: &User,
        links: &[User],
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut sessions = Vec::new();
        sessions.push((account, Kind::Console(account)));
        if account.key.is_some() {
            sessions.push((account, Kind::Gate));
        }
        sessions.extend(
            links.iter().flat_map(|link| {
                [(link, Kind::Key), (link, Kind::Console(link))]
            }),
        );
        self.aside(trust, turn, pace, key, &sessions, work).await
    }

    /// Carries `work` beside each of `sessions`, an account and the kind of
    /// its session; a session that fails leaves its line in the log while
    /// `work` and the other sessions serve on, and each session ends once
    /// `work` completes; answers the outcome of `work`.
    async fn aside<T>(
        &self,
        trust: &Trust,
        turn: &Cell<bool>,
        pace: &Pace,
        key: &str,
        sessions: &[(&User, Kind<'_>)],
        work: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let Some(((link, kind), rest)) = sessions.split_first() else {
            return work.await;
        };
        let work = Box::pin(self.aside(trust, turn, pace, key, rest, work));
        let token = match kind {
            Kind::Console(_) => Self::console(link),
            Kind::Gate => Self::gate(link),
            Kind::Key => Self::token(link),
        };
        let mut value = None;
        let worked = async { value = Some(work.await) };
        let timeouts = Cell::new(0);
        Self::maintain_registration(
            worked,
            async |work| {
                let bound = Self::handshake_bound(timeouts.get(), pace);
                let registered = Self::register(
                    trust,
                    key,
                    &token,
                    Some(bound),
                    Some(pace),
                    Some(&self.log),
                );
                // A linked account's key can disappear from its directory
                // while its WebSocket still receives heartbeats.
                let unlisted = async |_address| {
                    cfg_select! {
                        feature = "workspace" => {
                            if matches!(kind, Kind::Key) {
                                return Self::unlisted(
                                    _address, trust, link, key, &self.log,
                                )
                                .await;
                            }
                        }
                        _ => {}
                    }
                    core::future::pending().await
                };
                if let Err(error) = Self::registration_round(
                    registered, turn, *kind, work, &timeouts, pace, unlisted,
                )
                .await
                {
                    let line = format!(
                        "the relay session of {key} under {} ended: {error}",
                        link.sub
                    );
                    Self::note(Some(&self.log), line);
                }
            },
            || time::sleep(RETRY),
        )
        .await?;
        value.ok_or(ErrorKind::BrokenPipe)?
    }

    /// Starts a fresh registration after a failed handshake or a closed
    /// socket while the primary session is still active.
    async fn maintain_registration<
        F: Future<Output = ()>,
        D: Future<Output = Result<()>>,
    >(
        work: F,
        mut attempt: impl AsyncFnMut(Pin<&mut Fuse<F>>),
        delay: impl Fn() -> D,
    ) -> Result<()> {
        let mut work = pin!(work.fuse());
        loop {
            attempt(work.as_mut()).await;
            if work.is_terminated() {
                return Ok(());
            }
            match select(work.as_mut(), pin!(delay())).await {
                Either::Left(_) => return Ok(()),
                Either::Right((waited, _)) => waited?,
            }
        }
    }

    async fn registration_round(
        registered: impl Future<Output = Result<(Wss, SocketAddr)>>,
        turn: &Cell<bool>,
        kind: Kind<'_>,
        work: Pin<&mut impl Future<Output = ()>>,
        timeouts: &Cell<u32>,
        pace: &Pace,
        unlisted: impl AsyncFnOnce(SocketAddr) -> Result<()>,
    ) -> Result<()> {
        // A registration takes `SILENCE` at most, the bound of a silent
        // session, not `RETRY`: the handshake of DataPond-ARM under TCG
        // passed 20 s, so its console session ended as timed out every 40 s
        // from 624 on and the console found the machine on and off.
        // The registration ends itself at its bound through the shutdown of
        // its descriptor (`register`); this bound stands behind it.
        let bound =
            Self::handshake_bound(timeouts.get(), pace) * HANDSHAKE_BACKSTOP;
        let registered =
            Self::bounded_handshake(registered, bound, timeouts, pace);
        let registered = pin!(Self::in_turn(turn, registered));
        let ((wss, address), work) = match select(work, registered).await {
            Either::Left(_) => return Ok(()),
            Either::Right((wss, work)) => (wss?, work),
        };
        let queue = pipe::pipe2(QUEUE).await?;
        let mut stopped = false;
        let silence = pace.silence();
        let carried = Self::carry(
            wss,
            LOCAL,
            &queue,
            kind,
            &mut stopped,
            None,
            silence,
            unlisted(address),
        );
        let result = match select(work, pin!(carried)).await {
            Either::Left(((), carried)) => {
                match select(pin!(queue.tx.send(Message::Stop)), carried).await {
                    Either::Left((sent, carried)) => {
                        sent.and(carried.await.map(drop))
                    }
                    Either::Right((carried, _)) => carried.map(drop),
                }
            }
            Either::Right((carried, _)) => carried.map(drop),
        };
        let closed = queue.rx.close().await;
        let closed = closed.and(queue.tx.close().await);
        result.and(closed)
    }

    /// Hands each account of `accounts` to the relay owner through `tx`,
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

    /// Answers the outcome of `attempt` once it succeeds; each failure goes
    /// to `again`, which answers whether to attempt once more, and a `false`
    /// answers `None`.
    async fn persist<T>(
        mut attempt: impl AsyncFnMut() -> Result<T>,
        mut again: impl AsyncFnMut(Error) -> Result<bool>,
    ) -> Result<Option<T>> {
        loop {
            match attempt().await {
                Ok(value) => return Ok(Some(value)),
                Err(error) => {
                    if !again(error).await? {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Whether `next` names the account of `at`: its issuer, its subject and
    /// its key.
    fn same(next: &User, at: &User) -> bool {
        next.issuer == at.issuer && next.sub == at.sub && next.key == at.key
    }

    /// Hands the end of the wait of `RETRY` to the relay owner through `tx`.
    async fn retry(tx: TypedTx<Message, RawFd>) -> Result<()> {
        time::sleep(RETRY).await?;
        tx.send(Message::Retry).await
    }

    /// Hands `Retry` to the relay owner through `tx` at once, after an
    /// established session of the key ended, so the owner drains what that
    /// session left on its queue and registers again without `RETRY`.
    async fn again(tx: TypedTx<Message, RawFd>) -> Result<()> {
        tx.send(Message::Retry).await
    }

    /// The milliseconds of the wall clock.
    async fn now() -> Result<i64> {
        Ok(clock::wall_clock_now().await?.as_millisecond())
    }

    /// The time since `start`, the milliseconds of `now`; a clock set back
    /// answers zero.
    async fn since(start: i64) -> Result<Duration> {
        let took = Self::now().await?.saturating_sub(start).max(0);
        Ok(Duration::from_millis(took as u64))
    }

    /// Waits on the eDMA recv of `rx` for the next account, which sets
    /// `hand`, or for the end of the wait of `RETRY` when `user` stands,
    /// and answers that account; the stop answers `None`.
    async fn wait(
        rx: &TypedRx<Message>,
        mut user: Option<User>,
        hand: &mut bool,
    ) -> Result<Option<User>> {
        loop {
            match rx.next().await? {
                Message::Account(next) => {
                    *hand = true;
                    return Ok(Some(next));
                }
                Message::Retry => {
                    if let Some(user) = user.take() {
                        return Ok(Some(user));
                    }
                }
                Message::Stop => return Ok(None),
                // A task an owner left where it stood ends here with its
                // loopback stream. Its reply channel may already be closed
                // when the owner drains these messages before registering.
                Message::Answer(_, _, answer) => {
                    let _ =
                        answer.send(Err(ErrorKind::BrokenPipe.into())).await;
                }
                Message::Finish(_, answer) => {
                    let _ = answer.send(Ok(None)).await;
                }
                _ => {}
            }
        }
    }

    /// The token of the account of `user` in the form the relay compares:
    /// the key of the account, or the issuer and the subject of its sign-in
    /// while the account lacks its key.
    pub fn token(user: &User) -> String {
        match &user.key {
            Some(key) => [BEARER, key.as_str()].concat(),
            None => format!("{BEARER}{}{SUBJECT}{}", user.issuer, user.sub),
        }
    }

    // 교시: "https://relay.mobilex.kr/remote GET 으로 현재 사용자의 token 과
    // 일치하는 key 목록을 조회한 다음, 그 중 하나를 활용하고"
    /// The token of the subject of the account of `user`, the token the
    /// console names at the relay without a local controller
    /// (`controllerHeaders`, `crates/wasm-direct-webui/assets/discovery.js`).
    pub fn console(user: &User) -> String {
        [BEARER, user.sub.as_str()].concat()
    }

    /// The token of the gate of the account of `user`: its issuer and its
    /// subject with the mark `GATE`.
    pub fn gate(user: &User) -> String {
        format!("{BEARER}{}{SUBJECT}{}{GATE}", user.issuer, user.sub)
    }

    /// Asks the relay for `path` through `method` with `body` under the
    /// token of `user` over one TLS connection to the first address the
    /// name of the relay resolves to through the name servers the machine
    /// names at that call.
    pub async fn fetch(
        trust: &Trust,
        user: &User,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Response> {
        let addresses = Resolver::open().await?.resolve(RELAY).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let token = Self::token(user);
        let request = HttpRequest {
            method,
            host: RELAY,
            path,
            headers: &[(AUTHORIZATION, &token)],
            body,
        };
        Response::fetch(address, trust, request).await
    }

    /// Registers the controller under the token of `user` and the key `key`
    /// over one TLS connection to the relay; the relay commits the
    /// registration ahead of its 101 answer.
    pub async fn connect(trust: &Trust, key: &str, user: &User) -> Result<Wss> {
        let (wss, _) =
            Self::register(trust, key, &Self::token(user), None, None, None)
                .await?;
        Ok(wss)
    }

    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고, 예외는
    // 없다."
    /// Registers the controller under `token` and the key `key` over one TLS
    /// connection to the relay and returns the address of that connection.
    /// A handshake past `bound` ends through `socket::shutdown` of its
    /// descriptor, so its eDMA
    /// works in flight end at the end of the stream and the handshake runs
    /// to its failure in place of being dropped, and answers timed out
    /// (DataPond-ARM 632 under TCG: once its console and gate handshakes
    /// were dropped at their bound, five TLS connections to the relay stood
    /// established and every later registration of the two ran out of 60,
    /// 120 and 240 s, while curl.exe on the machine registered within 1 s).
    async fn register(
        trust: &Trust,
        key: &str,
        token: &str,
        bound: Option<Duration>,
        pace: Option<&Pace>,
        log: Option<&TypedTx<String, RawFd>>,
    ) -> Result<(Wss, SocketAddr)> {
        let addresses = Resolver::open().await?.resolve(RELAY).await?;
        let path = [PATH, key].concat();
        let headers = [(AUTHORIZATION, token)];
        let (fd, address) = Self::reach(&addresses, pace, log).await?;
        let raw = fd.as_raw_fd();
        let opened =
            Wss::over_with_rejection(fd, trust, RELAY, &path, &headers, |status| {
                Self::note(
                    log,
                    format!("relay registration of {key} answered HTTP {status}"),
                );
            });
        let wss = match bound {
            Some(bound) => Self::shut_within(opened, raw, bound).await,
            None => opened.await,
        }?;
        Ok((wss, address))
    }

    // 교시: "결함은 늘 우리 코드 탓" The connect took the first address the
    // resolver answered alone and waited on it without a bound, so a SYN
    // that met no answer held the registration in SynSent until the bound of
    // the whole handshake (DataPond-ARM 636: console and gate registrations
    // ran out of 240 s).
    /// The TCP connection to `PORT` of the first of `addresses` (the IPv4
    /// answers of the resolver in its order) that answers: each connect
    /// takes the bound of `pace` at most, one that fails or runs out of it
    /// leaves its line in `log` and the next address is tried; the address
    /// that answered leaves its line once each time it changes.
    async fn reach(
        addresses: &[Ipv4Addr],
        pace: Option<&Pace>,
        log: Option<&TypedTx<String, RawFd>>,
    ) -> Result<(OwnedFd, SocketAddr)> {
        let mut last: Error = ErrorKind::NotFound.into();
        let count = addresses.len();
        for (index, ip) in addresses.iter().enumerate() {
            let address = SocketAddrV4::new(*ip, PORT);
            let start = Self::now().await?;
            let connected = match pace {
                Some(pace) => {
                    let address = SocketAddr::V4(address);
                    Self::connect_within(address, pace.connect_bound()).await
                }
                None => socket::connect_tcp(SocketAddr::V4(address)).await,
            };
            let took = Self::since(start).await?.as_millis();
            let place = index + 1;
            match connected {
                Ok(fd) => {
                    if let Some(pace) = pace {
                        pace.connect.set(Duration::from_millis(took as u64));
                        let changed =
                            pace.address.replace(Some(address)) != Some(address);
                        if changed && log.is_some() {
                            let line = format!(
                                "the relay connects at {address} (IPv4 \
                                 {place} of {count}) in {took} ms"
                            );
                            Self::note(log, line);
                        }
                    }
                    return Ok((fd, SocketAddr::V4(address)));
                }
                Err(error) => {
                    if log.is_some() {
                        let line = format!(
                            "the relay connect at {address} (IPv4 {place} of \
                             {count}) failed in {took} ms: {error}"
                        );
                        Self::note(log, line);
                    }
                    last = error;
                }
            }
        }
        Err(last)
    }

    /// The work `opened` on the descriptor `raw` within `bound`: past it the
    /// descriptor shuts down through eDMA and `opened` runs on to its end,
    /// so no eDMA work of it is dropped in flight, and answers timed out.
    async fn shut_within<T>(
        opened: impl Future<Output = Result<T>>,
        raw: RawFd,
        bound: Duration,
    ) -> Result<T> {
        let mut opened = pin!(opened);
        match select(opened.as_mut(), pin!(time::sleep(bound))).await {
            Either::Left((opened, _)) => opened,
            Either::Right((slept, _)) => {
                slept?;
                let _ = socket::shutdown(raw).await;
                let _ = opened.await;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }

    /// Carries the streams of the registration `wss` to the local HTTP owner
    /// at `local` beside `work` and ends the session once `work` completes,
    /// the way a new sign-in ends it; answers the outcome of `work`.
    pub async fn session<T>(
        wss: Wss,
        local: SocketAddr,
        work: impl Future<Output = T>,
    ) -> Result<T> {
        Self::beside(async { Ok(wss) }, local, Kind::Key, work).await
    }

    /// Lets the session owner resume processing when a local socket stalls.
    async fn local_io<T>(
        operation: impl Future<Output = Result<T>>,
        wait: Duration,
    ) -> Result<T> {
        match select(pin!(operation), pin!(time::sleep(wait))).await {
            Either::Left((result, _)) => result,
            Either::Right((slept, _)) => {
                slept?;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }

    // 교시: "결함은 늘 우리 코드 탓" A connect past its bound was dropped in
    // flight through `local_io`, so its eDMA work completed into freed
    // memory and the connection it made stood open with no owner.
    /// The TCP connection to `address` within `bound`: the connect runs in a
    /// task of its own, so past `bound` it answers timed out at once while
    /// the connect runs on to its end, and the task closes the connection it
    /// made then.
    async fn connect_within(
        address: SocketAddr,
        bound: Duration,
    ) -> Result<OwnedFd> {
        let late = Rc::new(Cell::new(false));
        let marked = Rc::clone(&late);
        let connecting = spawn_local(async move {
            let connected = socket::connect_tcp(address).await;
            match connected {
                Ok(fd) if marked.get() => {
                    let _ = fd.close().await;
                    Err(ErrorKind::TimedOut.into())
                }
                connected => connected,
            }
        });
        match select(pin!(connecting), pin!(time::sleep(bound))).await {
            Either::Left((connected, _)) => connected,
            Either::Right((slept, _)) => {
                late.set(true);
                slept?;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }

    /// The counts of the words the relay sent, packets and heartbeats alike,
    /// to every session of this process and to the session of the key of
    /// the account, `HEARD` and
    /// `KEYED`, while the owner holds the sessions of an account, else
    /// `None`, for the watch of the controller (`Watch`), which ends a
    /// controller whose sessions, or whose session of the key alone, stand
    /// silent.
    pub fn words() -> Option<[u64; 2]> {
        let relaying = RELAYING.load(Ordering::Acquire);
        relaying.then(|| {
            [HEARD.load(Ordering::Relaxed), KEYED.load(Ordering::Relaxed)]
        })
    }

    /// The bound of the next registration after `timeouts` registrations in
    /// a row ran out of theirs: `SILENCE`, doubled for each such run up to
    /// `HANDSHAKE_DOUBLINGS` times, so a machine whose handshake takes past
    /// `SILENCE` registers on a later round in place of none (DataPond-ARM
    /// 631 under TCG: its key registered 47 s after the start, and the
    /// console and gate registrations of its account ran out of 60 s every
    /// 80 s for six hours, while a registration under the console token
    /// from the same machine through curl had its 101 within 1 s).
    /// Its base is the larger of `SILENCE` and `HANDSHAKE_SPAN` times the
    /// handshake of `pace`, the one this machine last took.
    fn handshake_bound(timeouts: u32, pace: &Pace) -> Duration {
        let base = SILENCE.max(pace.handshake.get() * HANDSHAKE_SPAN);
        base.min(SILENCE * HANDSHAKE_SPAN)
            * (1 << timeouts.min(HANDSHAKE_DOUBLINGS))
    }

    /// The registration `registered` within `bound`: one that runs out of
    /// it counts in `timeouts`, and one that stands clears them and leaves
    /// the time it took in `pace`.
    async fn bounded_handshake(
        registered: impl Future<Output = Result<(Wss, SocketAddr)>>,
        bound: Duration,
        timeouts: &Cell<u32>,
        pace: &Pace,
    ) -> Result<(Wss, SocketAddr)> {
        let start = Self::now().await?;
        let registered = Self::local_io(registered, bound).await;
        match &registered {
            Ok(_) => {
                timeouts.set(0);
                pace.handshake.set(Self::since(start).await?);
            }
            Err(error) if *error.kind() == ErrorKind::TimedOut => {
                timeouts.set(timeouts.get().saturating_add(1));
            }
            Err(_) => {}
        }
        registered
    }

    /// The handshake `handshake` once no other registration of the owner
    /// holds `turn`, which it holds until it ends or drops, so the TLS
    /// computation of one handshake takes the thread of the owner alone and
    /// its bound runs from its turn (DataPond-ARM 633 under TCG: the key
    /// handshake alone took 26 s while the console and gate ones beside it
    /// ran out of 60 and 120 s on every round).
    async fn in_turn<T>(
        turn: &Cell<bool>,
        handshake: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        while turn.replace(true) {
            time::sleep(TURN).await?;
        }
        let _held = Held(turn);
        handshake.await
    }

    /// The session of `session`, which passes the requests of `kind`.
    async fn beside<T>(
        registered: impl Future<Output = Result<Wss>>,
        local: SocketAddr,
        kind: Kind<'_>,
        work: impl Future<Output = T>,
    ) -> Result<T> {
        let queue = pipe::pipe2(QUEUE).await?;
        let tx = queue.tx.detach();
        let beside = async {
            let value = work.await;
            tx.send(Message::Stop).await.map(|()| value)
        };
        let mut stopped = false;
        let carried = async {
            let wss = registered.await?;
            Self::carry(
                wss,
                local,
                &queue,
                kind,
                &mut stopped,
                None,
                SILENCE,
                core::future::pending(),
            )
            .await
        };
        let (carried, value) = join(carried, beside).await;
        let closed = queue.rx.close().await;
        let closed = closed.and(queue.tx.close().await);
        carried.and(value).and_then(|value| closed.map(|()| value))
    }

    /// Carries the streams of the registration `wss` to the local HTTP owner
    /// at `local` through the pipe `queue` of the owner: the receiving half
    /// and the owner run together to their ends, and the descriptor closes
    /// after both; answers the account of a new sign-in that ended the
    /// session, when one did, and sets `stopped` when `Stop` ended it; the
    /// session passes the requests of `kind`.
    async fn carry(
        wss: Wss,
        local: SocketAddr,
        queue: &TypedPipe2<Message>,
        kind: Kind<'_>,
        stopped: &mut bool,
        log: Option<&TypedTx<String, RawFd>>,
        silence: Duration,
        unlisted: impl Future<Output = Result<()>>,
    ) -> Result<Option<User>> {
        let (mut receiver, sender) = wss.split();
        let raw = receiver.as_raw_fd();
        let tx = queue.tx.detach();
        let heard = Cell::new(true);
        // The session of the key of the account alone takes the log.
        let keyed = log.is_some();
        let receiving = async {
            let received =
                Self::receive(&mut receiver, tx, &heard, keyed).await;
            tx.send(Message::End(received)).await
        };
        let owning =
            Self::own(&queue.rx, sender, tx, local, kind, stopped, log);
        // A session whose receiving half takes nothing of the relay for
        // `SILENCE` ends with `TimedOut` and leaves its owner where it
        // stands, so the registration opens again in place of a session the
        // relay no longer carries or an owner that stopped taking the queue
        // (data-pond-ubuntu 626: 807 KB stood unread on the socket of a
        // registered session while every request through the relay timed
        // out).
        let owning =
            Self::watched(owning, &heard, tx, silence, Some(raw), unlisted);
        let mut next_account = None;
        let mut stop_requested = false;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The receiving half that outlives the owner waits for the closing
        // frame of the relay `ENDED` at most, as the owner does, so the stop
        // of a handover stands bound while the relay sends no closing frame
        // or the pipe the owner left fills (DataPond-ARM: "the relay owner
        // stands past its stop" at 12:26:02Z on a release with `ENDED`).
        let (received, owned) = {
            let mut receiving = pin!(receiving);
            match select(receiving.as_mut(), pin!(owning)).await {
                Either::Left((received, owning)) => (received, owning.await),
                // 교시: "결함은 늘 우리 코드 탓" The receiving half past
                // `ENDED` was dropped with its eDMA read in flight; the
                // socket now shuts down and the read runs to its end.
                Either::Right((owned, _)) => {
                    // The session of the key names each stage of its end
                    // from a task of its own, so a stage that stands shows
                    // in the log without the line holding it (644).
                    let ended = match &owned {
                        Ok(Some(_)) => String::from("a new account"),
                        Ok(None) => String::from("its end"),
                        Err(error) => format!("{error}"),
                    };
                    Self::note(
                        log,
                        format!("the relay owner of the key ended: {ended}"),
                    );
                    // 교시: "결함은 늘 우리 코드 탓" The owner no longer
                    // takes the queue, so a receiving half that hands it a
                    // frame or its end waited on the full pipe without end,
                    // past the shutdown of its socket, and the session never
                    // opened again (data-pond-ubuntu arm64 645: the owner of
                    // the key ended at 08:54:10Z, no line came after it, and
                    // the watch restarted the controller at 09:05:43Z with
                    // the accept loop at 0); the queue now drains while the
                    // receiving half runs to its end.
                    let mut drain = pin!(Self::drain(
                        &queue.rx,
                        &mut next_account,
                        &mut stop_requested,
                    ));
                    let mut receiving = pin!(async {
                        match select(receiving.as_mut(), drain.as_mut()).await
                        {
                            Either::Left((received, _)) => received,
                            Either::Right((never, _)) => match never {},
                        }
                    });
                    let bound = pin!(time::sleep(ENDED));
                    match select(receiving.as_mut(), bound).await {
                        Either::Left((received, _)) => (received, owned),
                        Either::Right((bound, _)) => {
                            let _ = socket::shutdown(raw).await;
                            let _ = receiving.await;
                            Self::note(
                                log,
                                String::from(
                                    "the receiving half of the key ended past \
                                     its shutdown",
                                ),
                            );
                            (bound, owned)
                        }
                    }
                }
            }
        };
        let closed = receiver.close().await;
        let outcome = received.and(closed).and(owned);
        if stop_requested {
            *stopped = true;
            return Ok(None);
        }
        next_account.map_or(outcome, |user| Ok(Some(user)))
    }

    /// Hands `line` to the log owner through `log`, when there is one, from a
    /// task of its own, so a log owner that takes nothing holds no session.
    fn note(log: Option<&TypedTx<String, RawFd>>, line: String) {
        if let Some(log) = log {
            let log = log.detach();
            spawn_local(async move {
                let _ = log.send(line).await;
            });
        }
    }

    /// Hands each packet and the payload of each ping of the receiving half
    /// to the owner through `tx`, until the relay sends its closing frame.
    /// Each of them, the heartbeat of the relay among the packets, sets
    /// `heard`, and counts in `KEYED` too for the session of the key of the
    /// account, `keyed`.
    async fn receive(
        receiver: &mut Receiver,
        tx: TypedTx<Message, RawFd>,
        heard: &Cell<bool>,
        keyed: bool,
    ) -> Result<()> {
        let word = || {
            heard.set(true);
            HEARD.fetch_add(1, Ordering::Relaxed);
            if keyed {
                KEYED.fetch_add(1, Ordering::Relaxed);
            }
        };
        loop {
            let ping = async |bytes| {
                word();
                tx.send(Message::Ping(bytes)).await
            };
            let Some(packet) =
                receiver.recv_limit(HEADER + CHUNK, ping).await?
            else {
                return Ok(());
            };
            word();
            tx.send(Message::Packet(packet)).await?;
        }
    }

    /// Clears `heard` every `every` and answers `TimedOut` once a wait of
    /// `every` passed with `heard` left clear and a third of `every`, one
    /// heartbeat of the relay, passed after it with `heard` still clear; it
    /// answers through no pipe, so an owner that stopped taking its queue
    /// cannot hold it. The second look lets the receiving half read what
    /// waited on the socket while the whole loop stood (ubuntu-arm64 628
    /// under TCG: five sessions ended as timed out within 45 minutes while
    /// 626 ended none, and each end dropped its VPN pairs).
    async fn watch(heard: &Cell<bool>, every: Duration) -> Result<()> {
        loop {
            time::sleep(every).await?;
            if heard.replace(false) {
                continue;
            }
            time::sleep(every / 3).await?;
            if !heard.get() {
                return Err(ErrorKind::TimedOut.into());
            }
        }
    }

    // 교시: "결함은 늘 우리 코드 탓"
    /// Answers `NotFound` once the directory of the relay under the token
    /// of `user` at the session's relay address omits `key` or the relay
    /// cannot forward to it on `LISTED_MISSES` checks, `LISTED` apart.
    /// Failed or timed-out checks leave the previous count. The checks run
    /// in their own tasks to completion.
    #[cfg(feature = "workspace")]
    async fn unlisted(
        address: SocketAddr,
        trust: &Trust,
        user: &User,
        key: &str,
        log: &TypedTx<String, RawFd>,
    ) -> Result<()> {
        let mut misses = 0;
        // 교시: "결함은 늘 우리 코드 탓" The relay answered 404 for the key
        // of data-pond-ubuntu arm64 from each start of 644 on (2026-12-11
        // 05:11, 05:42, 06:02 and 06:14 KST) while its session of the key
        // stood past both bounds of `LISTED` and of its silence with no
        // line; each outcome of the read now leaves one line when it
        // changes, from a task of its own, so no line holds the session.
        let mut told = String::new();
        loop {
            time::sleep(LISTED).await?;
            let (authorities, token) = (trust.to_vec(), Self::token(user));
            let key = String::from(key);
            let read = spawn_local(async move {
                let headers = [(AUTHORIZATION, token.as_str())];
                let request = |path| HttpRequest {
                    method: GET,
                    host: RELAY,
                    path,
                    headers: &headers,
                    body: &[],
                };
                let response = Response::fetch(
                    address,
                    &authorities,
                    request(DIRECTORY),
                )
                .await?;
                if response.status != OK {
                    return Ok(RegistrationCheck::Directory(response.status));
                }
                if !Self::listed(&response.body, &key).await? {
                    return Ok(RegistrationCheck::Unlisted);
                }
                // The relay commits the exact-key route and the directory
                // in separate operations. A listed key can still return
                // 404, preventing peers from reaching its rendezvous.
                let path = format!("{DIRECTORY}/{key}{INFO}");
                let response =
                    Response::fetch(address, &authorities, request(&path))
                        .await?;
                Ok::<_, Error>(RegistrationCheck::Route(response.status))
            });
            let bound = time::sleep(LISTED_WAIT);
            let read = match select(pin!(read), pin!(bound)).await {
                Either::Left((read, _)) => Some(read),
                Either::Right(_) => None,
            };
            let outcome = match &read {
                None => String::from("ran out of its bound"),
                Some(Err(error)) => format!("failed: {error}"),
                Some(Ok(check)) => {
                    let (count, result) = check.outcome(misses);
                    misses = count;
                    format!("{result}, misses: {misses}")
                }
            };
            if outcome != told {
                let line = format!("the relay registration check {outcome}");
                let log = log.detach();
                spawn_local(async move {
                    let _ = log.send(line).await;
                });
                told = outcome;
            }
            if misses >= LISTED_MISSES {
                return Err(ErrorKind::NotFound.into());
            }
        }
    }

    #[cfg(any(feature = "workspace", test))]
    async fn listed(body: &[u8], key: &str) -> Result<bool> {
        let keys: Vec<String> = body.parse_json_bytes().await?;
        Ok(!key.is_empty() && keys.iter().any(|entry| entry == key))
    }

    /// The outcome of `owning`; once `watch` finds `heard` clear through a
    /// wait of `every`, the end of the receiving half with `TimedOut` goes
    /// to the owner through `tx` and the owner gets `ENDED` for each of the
    /// hand and its own end, so an owner that takes its queue shuts its
    /// local streams and answers its tasks (ubuntu-arm64 627: an owner left
    /// where it stood kept the loopback streams of its tasks open, and the
    /// local HTTP owner answered nothing more); an owner that took nothing
    /// within the bound is left where it stands with `TimedOut` (626).
    async fn watched<T>(
        owning: impl Future<Output = Result<Option<T>>>,
        heard: &Cell<bool>,
        tx: TypedTx<Message, RawFd>,
        every: Duration,
        raw: Option<RawFd>,
        unlisted: impl Future<Output = Result<()>>,
    ) -> Result<Option<T>> {
        let mut owning = pin!(owning);
        // A session the relay no longer lists ends as a silent one does.
        let watching = async {
            let watch = pin!(Self::watch(heard, every));
            match select(watch, pin!(unlisted)).await {
                Either::Left((ended, _)) | Either::Right((ended, _)) => ended,
            }
        };
        let silent = match select(owning.as_mut(), pin!(watching)).await {
            Either::Left((owned, _)) => return owned,
            Either::Right((silent, _)) => silent,
        };
        let silent = silent.map(|()| None);
        // 교시: "결함은 늘 우리 코드 탓" The end of a silent session dropped
        // the owner with the eDMA works of its relay socket in flight once
        // it took nothing within `ENDED` (DataPond-ARM 639: every relay
        // session of the account ended as timed out from 2026-12-11 05:03
        // KST on, 17 connections to the relay stood in CLOSE_WAIT, and the
        // controller ended in 0xc0000374 at 05:33 KST). The socket now shuts
        // down, so each send of the owner ends, the end goes to the owner
        // from a task of its own, and the owner runs to its end.
        let ended = Message::End(Err(ErrorKind::TimedOut.into()));
        spawn_local(async move {
            let _ = tx.send(ended).await;
        });
        match select(owning.as_mut(), pin!(time::sleep(ENDED))).await {
            Either::Left((owned, _)) => owned,
            Either::Right(_) => {
                let Some(raw) = raw else {
                    return silent;
                };
                let _ = socket::shutdown(raw).await;
                // An owner that still takes nothing past the shutdown holds
                // no work on the socket any more and is left where it stands
                // (626).
                match select(owning, pin!(time::sleep(ENDED))).await {
                    // A new account can reach the owner during shutdown.
                    Either::Left((Ok(Some(account)), _)) => Ok(Some(account)),
                    Either::Left((owned, _)) => owned.and(silent),
                    Either::Right(_) => silent,
                }
            }
        }
    }

    /// Drains the outgoing session while its receiver shuts down. Answers
    /// pending streams and preserves account changes and stop for the owner
    /// that will decide whether to register again.
    async fn drain(
        rx: &TypedRx<Message>,
        next_account: &mut Option<User>,
        stop_requested: &mut bool,
    ) -> Infallible {
        while let Ok(message) = rx.next().await {
            match message {
                Message::Account(user) => *next_account = Some(user),
                Message::Stop => *stop_requested = true,
                Message::Answer(_, _, answer) => {
                    let _ =
                        answer.send(Err(ErrorKind::BrokenPipe.into())).await;
                }
                Message::Finish(_, answer) => {
                    let _ = answer.send(Ok(None)).await;
                }
                Message::End(_)
                | Message::Packet(_)
                | Message::Ping(_)
                | Message::Retry => {}
            }
        }
        core::future::pending().await
    }

    /// A reply to a finished local stream can race with its pipe closing.
    /// Only a failure outside that stream should end the relay session.
    async fn reply(answer: TypedTx<Answer, RawFd>, value: Answer) -> Result<()> {
        match answer.send(value).await {
            Err(error) if *error.kind() == ErrorKind::BrokenPipe => Ok(()),
            sent => sent,
        }
    }

    // 교시: "모든 기능이 바로 수행되고" and "모든 I/O 와 프로세스 작업은 오직
    // eDMA 를 통해서만 가능하고, 예외는 없다."
    /// The owner of a session: waits on the eDMA recv of `rx` for each
    /// message and sends what it calls for through `sender`. `OPEN` connects
    /// a stream to the local HTTP owner at `local`, sends it the head and
    /// spawns the task of its answer, and a stream whose connection or head
    /// fails leaves at once as `CLOSE`; `DATA` sends the chunk to the local
    /// connection while it takes the request and grants its credit back, so
    /// the fault of one stream leaves the session and every other stream
    /// serving; `CLOSE` drops the stream;
    /// `CREDIT` sends the chunk that waited for it or keeps the credit; the
    /// heartbeat and the other packets pass. Each answer chunk leaves as
    /// `DATA` within the credits of its stream, and the end of an answer
    /// leaves as `CLOSE`. A new account, `Stop`, the end of the receiving
    /// half or a fault ends the carrying: the closing frame of the client
    /// leaves, the local connection of each stream shuts down, so a request
    /// the local HTTP owner holds reads the end of its client and its answer
    /// task ends, each chunk that waits for its credit takes a broken pipe,
    /// the owner answers on until the receiving half met the closing frame of
    /// the relay and every answer task ended, and then the closing alert of
    /// the client leaves (RFC 6455 clause 7.1.1); answers the new account,
    /// when one came, and sets `stopped` when `Stop` came. A session of
    /// `Kind::Gate` opens a stream only for a head whose request line `GATES`
    /// names, and one of `Kind::Console` only for a head that `admit` admits;
    /// any other head leaves at once as `CLOSE`.
    async fn own(
        rx: &TypedRx<Message>,
        mut sender: Sender,
        tx: TypedTx<Message, RawFd>,
        local: SocketAddr,
        passes: Kind<'_>,
        stopped: &mut bool,
        log: Option<&TypedTx<String, RawFd>>,
    ) -> Result<Option<User>> {
        let log = log.filter(|_| cfg!(all(windows, target_arch = "aarch64")));
        if log.is_some() {
            Self::note(log, String::from("relay account session established"));
        }
        let mut first_ping = true;
        let mut streams = BTreeMap::<u64, Stream>::new();
        let mut verified = BTreeMap::<String, i64>::new();
        let mut outgoing = Vec::new();
        let mut tasks = usize::MIN;
        let carried: Result<(Option<User>, Option<Result<()>>)> = async {
            loop {
                match rx.next().await? {
                    Message::Account(user) => return Ok((Some(user), None)),
                    Message::Answer(id, bytes, answer) => {
                        let Some(stream) = streams.get_mut(&id) else {
                            let broken = Err(ErrorKind::BrokenPipe.into());
                            Self::reply(answer, broken).await?;
                            continue;
                        };
                        if stream.credits == usize::MIN {
                            stream.pending = Some(Pending { answer, bytes });
                            continue;
                        }
                        stream.credits -= ONE;
                        let payload = packet(&mut outgoing, DATA, id, &bytes);
                        let sent =
                            sender.send(payload).await.map(|()| Some(bytes));
                        Self::reply(answer, sent).await?;
                    }
                    Message::End(received) => {
                        return Ok((None, Some(received)));
                    }
                    Message::Finish(id, answer) => {
                        tasks = tasks.saturating_sub(ONE);
                        if streams.remove(&id).is_some() {
                            sender.send(&packet_header(CLOSE, id)).await?;
                        }
                        Self::reply(answer, Ok(None)).await?;
                    }
                    Message::Packet(bytes) => {
                        let Some((&kind, rest)) = bytes.split_first() else {
                            return Err(ErrorKind::InvalidData.into());
                        };
                        let id =
                            rest.split_first_chunk::<{ size_of::<u64>() }>();
                        let Some((id, payload)) = id else {
                            return Err(ErrorKind::InvalidData.into());
                        };
                        let id = u64::from_le_bytes(*id);
                        match kind {
                            OPEN => {
                                // A stream leaves no line of its own: the
                                // relay worker of DataPond-ARM sent one per
                                // stream across threads into the log pipe of
                                // 64 lines, and in a burst of the console
                                // (629: 539 lines in 11 minutes, 32 within a
                                // second) the log, the relay worker and the
                                // loopback listener all stood waiting from
                                // 20:37:17Z on.
                                let opened = async {
                                    match passes {
                                        Kind::Gate if !gated(payload) => {
                                            let error = ErrorKind::NotFound;
                                            return Err(error.into());
                                        }
                                        Kind::Console(user) => {
                                            let verified = &mut verified;
                                            Self::admit(
                                                user, payload, verified,
                                            )
                                            .await?;
                                        }
                                        _ => {}
                                    }
                                    // 교시: "결함은 늘 우리 코드 탓" The
                                    // loopback connect and write past their
                                    // bounds were dropped in flight, so the
                                    // connection stood open with no owner
                                    // and its eDMA work completed into freed
                                    // memory (DataPond-ARM 639, 2026-12-11
                                    // 05:25 KST: five loopback connections of
                                    // the controller to itself established
                                    // and unread, the listener backlog full,
                                    // and 0xc0000374 at 05:33 KST).
                                    let fd = Self::connect_within(
                                        local,
                                        LOOPBACK_WAIT,
                                    )
                                    .await?;
                                    let raw = fd.as_raw_fd();
                                    if let Err(error) = Self::shut_within(
                                        socket::send_exact(payload, raw),
                                        raw,
                                        LOOPBACK_WRITE_WAIT,
                                    )
                                    .await
                                    {
                                        let _ = fd.close().await;
                                        return Err(error);
                                    }
                                    Result::Ok(fd)
                                };
                                let fd = match opened.await {
                                    Ok(fd) => fd,
                                    Err(error) => {
                                        if log.is_some() {
                                            Self::note(
                                                log,
                                                format!("relay request stream={id} failed: {error}"),
                                            );
                                        }
                                        let close = packet_header(CLOSE, id);
                                        sender.send(&close).await?;
                                        continue;
                                    }
                                };
                                // The pipe of the answer stands ahead of the
                                // table, so every stream the table takes
                                // ends with `Finish`.
                                let Ok(pipe) = pipe::pipe2(ANSWER).await else {
                                    fd.close().await?;
                                    let close = packet_header(CLOSE, id);
                                    sender.send(&close).await?;
                                    continue;
                                };
                                let stream = Stream {
                                    credits: CHUNKS,
                                    fd: Some(fd.as_raw_fd()),
                                    pending: None,
                                };
                                streams.insert(id, stream);
                                tasks += ONE;
                                spawn_local(Self::answer(id, fd, pipe, tx));
                            }
                            DATA => {
                                if let Some(stream) = streams.get_mut(&id) {
                                    if let Some(fd) = stream.fd
                                        && Self::shut_within(
                                            socket::send_exact(payload, fd),
                                            fd,
                                            LOOPBACK_WRITE_WAIT,
                                        )
                                        .await
                                        .is_err()
                                    {
                                        let _ = socket::shutdown(fd).await;
                                        stream.fd = None;
                                    }
                                    let credit = packet_header(CREDIT, id);
                                    sender.send(&credit).await?;
                                }
                            }
                            CLOSE => {
                                let stream = streams.remove(&id);
                                // 교시: "결함은 늘 우리 코드 탓" A stream
                                // the client closed left its loopback
                                // connection open, so its answer task read
                                // on until the local HTTP owner answered
                                // (DataPond-ARM 643: from 2026-12-11 11:04
                                // KST on 108 loopback streams of the relay
                                // worker stood reading, and the worker
                                // polled its port with a zero wait on 367
                                // of 400 samples at 97% of a core); the
                                // connection now shuts down, so a local
                                // owner that serves ends it at once.
                                if let Some(fd) =
                                    stream.as_ref().and_then(|stream| stream.fd)
                                {
                                    let _ = socket::shutdown(fd).await;
                                }
                                if let Some(Pending { answer, .. }) =
                                    stream.and_then(|stream| stream.pending)
                                {
                                    let broken =
                                        Err(ErrorKind::BrokenPipe.into());
                                    Self::reply(answer, broken).await?;
                                }
                            }
                            CREDIT => {
                                let Some(stream) = streams.get_mut(&id) else {
                                    continue;
                                };
                                let Some(Pending { answer, bytes }) =
                                    stream.pending.take()
                                else {
                                    stream.credits += ONE;
                                    continue;
                                };
                                let payload =
                                    packet(&mut outgoing, DATA, id, &bytes);
                                let sent = sender
                                    .send(payload)
                                    .await
                                    .map(|()| Some(bytes));
                                Self::reply(answer, sent).await?;
                            }
                            _ => {}
                        }
                    }
                    Message::Ping(bytes) => {
                        sender.pong(&bytes).await?;
                        if mem::take(&mut first_ping) && log.is_some() {
                            Self::note(
                                log,
                                String::from("relay keepalive acknowledged"),
                            );
                        }
                    }
                    Message::Retry => {}
                    Message::Stop => {
                        *stopped = true;
                        return Ok((None, None));
                    }
                }
            }
        }
        .await;
        let (mut next, mut received, fault) = match carried {
            Ok((next, received)) => (next, received, Ok(())),
            Err(error) => (None, None, Err(error)),
        };
        let mut ended = sender.end().await;
        for stream in streams.into_values() {
            if let Some(fd) = stream.fd {
                ended = ended.and(socket::shutdown(fd).await);
            }
            if let Some(Pending { answer, .. }) = stream.pending {
                Self::reply(answer, Err(ErrorKind::BrokenPipe.into())).await?;
            }
        }
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // A local error can end the owner while the relay keeps sending
        // heartbeats without acknowledging the close. Bound the wait for
        // its closing frame on every exit so registration can resume.
        let mut bound = pin!(time::sleep(ENDED).fuse());
        // The answer tasks hold eDMA works on their loopback streams, so the
        // bound ends the wait for the closing frame alone and the owner reads
        // on until each task ends: a task left at the end of the owner drops
        // with its works in flight once the runtime of the relay worker
        // drops (DataPond-ARM 633: abort 0xc0000409 in the drop of
        // `Relay::answer` at the end of the relay worker, at the stop the
        // package of the release handed it).
        let mut bounded = false;
        while (received.is_none() && !bounded) || tasks > usize::MIN {
            let message = match select(pin!(rx.next()), bound.as_mut()).await {
                Either::Left((message, _)) => message?,
                Either::Right(_) => {
                    bounded = true;
                    continue;
                }
            };
            match message {
                Message::Account(user) => next = Some(user),
                Message::Answer(_, _, answer) => {
                    Self::reply(answer, Err(ErrorKind::BrokenPipe.into()))
                        .await?;
                }
                Message::End(outcome) => received = Some(outcome),
                Message::Finish(_, answer) => {
                    tasks = tasks.saturating_sub(ONE);
                    Self::reply(answer, Ok(None)).await?;
                }
                Message::Packet(_) | Message::Ping(_) | Message::Retry => {}
                Message::Stop => *stopped = true,
            }
        }
        let closed = sender.close().await;
        match next {
            Some(user) => Ok(Some(user)),
            None => {
                let received = received.transpose().and(closed);
                fault.and(ended).and(received).map(|()| None)
            }
        }
    }

    // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
    /// Admits `head`, the head of a stream of the session of the subject of
    /// `user`, once its `CONSOLE` header names a bearer access token that the
    /// userinfo endpoint of the issuer of `user` answers for the subject of
    /// `user` (`Account::verify`); the token then stays in `verified` for
    /// `VERIFIED` milliseconds, so the later streams under it pass at once,
    /// and a head without such a token answers `PermissionDenied`.
    async fn admit(
        user: &User,
        head: &[u8],
        verified: &mut BTreeMap<String, i64>,
    ) -> Result<()> {
        let now = clock::wall_clock_now().await?.as_millisecond();
        verified.retain(|_, until| *until > now);
        let token = bearer(head).ok_or(ErrorKind::PermissionDenied)?;
        if verified.contains_key(token) {
            return Ok(());
        }
        // The ask of the issuer stands bound, so a silent issuer leaves the
        // stream as `CLOSE` in place of holding every stream of the session.
        Self::local_io(Account::verify(user, token), ADMIT_WAIT).await?;
        verified.insert(String::from(token), now + VERIFIED);
        Ok(())
    }

    // 교시: "릴레이: 신원증명 및 다른 컨트롤러를 중계. REST API 및 WS 중계."
    // and "wasm-direct-core, wasm-direct-http 를 쓰지 않고 니놈 새끼들이 감히
    // 지좆대로 구현을 쳐 해서 코드가 씨발 개판이 돼가는 모습을 더는 보고있을 수
    // 없다."
    /// The task of the answer of stream `id`: hands each chunk the local
    /// HTTP owner answers on `fd` to the session owner through `tx` and
    /// waits on the eDMA recv of its pipe `pipe` for the outcome of its
    /// packet, until the `ResponseDecoder` of wasm-direct-http reads a whole
    /// answer or the local HTTP owner closes the connection; an answer the
    /// decoder leaves, the 101 of an upgrade, streams until that close. Then
    /// it hands the end of the answer, waits until the stream left the table
    /// of the session owner, and closes the descriptor: the head of the relay
    /// carries `Connection: close` (`crates/wasm-direct-relay`
    /// `src/request.rs:265-268`), and a client that sends it closes the
    /// connection after reading the final response (RFC 9112 clause 9.6).
    async fn answer(
        id: u64,
        fd: OwnedFd,
        pipe: TypedPipe2<Answer>,
        tx: TypedTx<Message, RawFd>,
    ) -> Result<()> {
        let raw = fd.as_raw_fd();
        let count = CHUNK.to_u64();
        let answered = async {
            let sent = async {
                let answer = pipe.tx.detach();
                let mut decoder = Some(ResponseDecoder::new());
                let mut bytes = Vec::new();
                loop {
                    bytes.clear();
                    let read = socket::recv(raw, &mut bytes, count, true);
                    if read.await? == u64::MIN {
                        return Ok(());
                    }
                    let whole =
                        decoder.as_mut().map(|whole| whole.push(&bytes));
                    let whole = match whole {
                        Some(Ok(whole)) => whole,
                        Some(Err(_)) | None => {
                            decoder = None;
                            false
                        }
                    };
                    tx.send(Message::Answer(id, bytes, answer)).await?;
                    bytes = pipe
                        .rx
                        .next()
                        .await??
                        .ok_or(ErrorKind::InvalidData)?;
                    if whole {
                        return Ok(());
                    }
                }
            };
            let sent = sent.await;
            let finished = async {
                tx.send(Message::Finish(id, pipe.tx.detach())).await?;
                pipe.rx.next().await?.map(drop)
            };
            let finished = finished.await;
            pipe.rx.close().await?;
            pipe.tx.close().await?;
            sent.and(finished)
        };
        let answered = answered.await;
        fd.close().await?;
        answered
    }
}

/// The pace of this machine toward the relay that the bounds of its
/// registrations and sessions follow: the connect and the handshake of the
/// last registration that stood, and the address that answered it.
#[derive(Default)]
struct Pace {
    connect: Cell<Duration>,
    handshake: Cell<Duration>,
    address: Cell<Option<SocketAddrV4>>,
}

impl Pace {
    /// The bound of one connect: the larger of `CONNECT` and `CONNECT_SPAN`
    /// times the last connect.
    fn connect_bound(&self) -> Duration {
        CONNECT.max(self.connect.get() * CONNECT_SPAN)
    }

    /// The wait in which a session hears nothing of the relay before it ends
    /// as dead: `SILENCE` and `SILENCE_SPAN` times the last handshake, so a
    /// machine whose loop runs slow keeps a session the relay still carries.
    fn silence(&self) -> Duration {
        SILENCE + self.handshake.get() * SILENCE_SPAN
    }
}

/// The hold of the turn of the handshakes of a relay owner, which a
/// handshake that ends or drops gives back.
struct Held<'a>(&'a Cell<bool>);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Answers the access token that the `CONSOLE` header among the header lines
/// of `head` names after `BEARER`, when one does.
fn bearer(head: &[u8]) -> Option<&str> {
    let head = str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n").take_while(|line| !line.is_empty());
    let value = lines.find_map(|line| {
        let (name, value) = line.split_at_checked(CONSOLE.len())?;
        name.as_bytes()
            .eq_ignore_ascii_case(CONSOLE)
            .then_some(value)
    });
    value?.trim().strip_prefix(BEARER)
}

/// Answers whether the request line of `head` is one of `GATES`: its method,
/// its target and then exactly the count of lowercase hex digits it names.
fn gated(head: &[u8]) -> bool {
    let line = head.split(|&byte| byte == LINE).next().unwrap_or_default();
    let mut parts = line.split(|&byte| byte == SPACE);
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return false;
    };
    GATES.iter().any(|&(name, path, digits)| {
        let rest = target.strip_prefix(path).filter(|_| method == name);
        rest.is_some_and(|rest| {
            rest.len() == digits && rest.iter().all(|byte| HEX.contains(byte))
        })
    })
}

/// Encodes the kind and stream identifier of a relay packet.
fn packet_header(kind: u8, id: u64) -> [u8; HEADER] {
    let mut header = [kind; HEADER];
    header[1..].copy_from_slice(&id.to_le_bytes());
    header
}

/// Writes the packet of the relay tunnel into the session's send buffer.
fn packet<'a>(
    bytes: &'a mut Vec<u8>,
    kind: u8,
    id: u64,
    payload: &[u8],
) -> &'a [u8] {
    bytes.clear();
    bytes.reserve(HEADER + payload.len());
    bytes.extend_from_slice(&packet_header(kind, id));
    bytes.extend_from_slice(payload);
    bytes
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};
    use core::{
        cell::Cell,
        future::{pending, poll_fn, ready},
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        pin::pin,
        task::Poll,
        time::Duration,
    };

    use wasm_direct_console::user::User;
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        builtins::pipe,
        default::TryDefault,
        error::ErrorKind,
        fd::AsRawFd,
        futures::future::{Either, join, select},
        serde::BytesSerialize,
    };
    use wasm_direct_dns::resolver::Resolver;
    use wasm_direct_http::{
        HttpHandle, HttpRoutePattern, HttpServer, StaticHttpRouter,
        wire::HttpRequest,
    };
    use wasm_direct_tls::{response::Response, trust::Trust};

    use crate::{http::Http, identity::Identity};

    use super::{
        Kind, Message, Pace, Relay, bearer,
        consts::{ANSWER, CONNECT, HANDSHAKE_SPAN, PORT, QUEUE, RELAY, SILENCE},
        gated,
    };

    /// A handshake whose server never answers ends at its bound through the
    /// shutdown of its descriptor: its eDMA read runs to the end of the
    /// stream in place of being dropped in flight, the answer is timed out,
    /// and the server reads the end of the stream (DataPond-ARM 632: dropped
    /// handshakes left five connections to the relay established).
    #[test]
    fn a_handshake_past_its_bound_ends_its_read_through_a_shutdown() {
        /// The address of the silent server of the case.
        const SILENT: SocketAddr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_341));

        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let listener = builtins::socket::bind_tcp(SILENT).await.unwrap();
            builtins::socket::listen(listener.as_raw_fd(), 1)
                .await
                .unwrap();
            let fd = builtins::socket::connect_tcp(SILENT).await.unwrap();
            let server = builtins::socket::accept(listener.as_raw_fd());
            let server = server.await.unwrap();
            let raw = fd.as_raw_fd();
            let read = Cell::new(false);
            let opened = async {
                let mut bytes = Vec::<u8>::new();
                let got = builtins::socket::recv(raw, &mut bytes, 16, true);
                let got = got.await;
                read.set(true);
                got.map(drop)
            };
            let bound = Duration::from_millis(50);
            let ended = Relay::shut_within(opened, raw, bound).await;
            assert_eq!(*ended.err().unwrap().kind(), ErrorKind::TimedOut);
            assert!(read.get());
            let mut bytes = Vec::<u8>::new();
            let peer = server.as_raw_fd();
            let got = builtins::socket::recv(peer, &mut bytes, 16, true);
            assert_eq!(got.await.unwrap(), 0);
            fd.close().await.unwrap();
            server.close().await.unwrap();
            listener.close().await.unwrap();
        });
    }

    /// A registration that runs out of its bound doubles the bound of the
    /// next one up to four times `SILENCE`, and a refusal leaves the count
    /// where it stands (DataPond-ARM 631: the console and gate handshakes
    /// ran out of 60 s on every round for six hours).
    /// The handshakes of one owner take turns: one that waits for the turn
    /// starts after the one that holds it ends, and a handshake dropped
    /// while it holds the turn gives it back (DataPond-ARM 633: the console
    /// and gate handshakes beside the key one ran out of their bounds).
    /// A directory without the key counts one more miss, one that names it
    /// clears the count (642: the relay answered 404 for the key of
    /// data-pond-ubuntu arm64 while its session stood).
    #[test]
    fn a_directory_contains_only_exact_keys() {
        let key = "d8fa13fb-ffeb-47b9-97b0-c128b7af190d";
        let listed = format!("[\"{key}\"]");
        let unlisted = "[\"5d6d430f-21fd-40e4-a771-f99031823062\"]";
        let embedded = format!("[\"{key}-other\"]");
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            for (body, expected) in [
                (unlisted, false),
                (&listed, true),
                (&embedded, false),
                ("[]", false),
            ] {
                let listed = Relay::listed(body.as_bytes(), key).await.unwrap();
                assert_eq!(listed, expected);
            }
            assert!(Relay::listed(b"{}", key).await.is_err());
        });
    }

    #[test]
    fn a_listed_key_with_a_missing_route_counts_a_miss() {
        use super::RegistrationCheck;

        assert_eq!(RegistrationCheck::Unlisted.outcome(0).0, 1);
        assert_eq!(RegistrationCheck::Route(404).outcome(1).0, 2);
        assert_eq!(RegistrationCheck::Route(200).outcome(1).0, 0);
        assert_eq!(RegistrationCheck::Route(503).outcome(1).0, 1);
        assert_eq!(RegistrationCheck::Directory(404).outcome(1).0, 1);
    }

    #[test]
    fn handshakes_take_turns() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let turn = Cell::new(false);
            let order = Cell::new(0u32);
            let first = Relay::in_turn(&turn, async {
                assert_eq!(order.replace(1), 0);
                builtins::time::sleep(Duration::from_millis(50)).await?;
                assert_eq!(order.replace(2), 1);
                Ok(())
            });
            let second = Relay::in_turn(&turn, async {
                assert_eq!(order.replace(3), 2);
                Ok(())
            });
            let (first, second) = join(first, second).await;
            first.unwrap();
            second.unwrap();
            assert_eq!(order.get(), 3);
            assert!(!turn.get());
            {
                let mut held = pin!(Relay::in_turn(&turn, pending::<
                    super::Result<()>,
                >()));
                poll_fn(|cx| {
                    assert!(held.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert!(turn.get());
            }
            assert!(!turn.get());
        });
    }

    #[test]
    fn a_handshake_past_its_bound_takes_a_longer_one_next() {
        assert_eq!(Relay::handshake_bound(0, &Pace::default()), SILENCE);
        assert_eq!(Relay::handshake_bound(1, &Pace::default()), SILENCE * 2);
        assert_eq!(Relay::handshake_bound(2, &Pace::default()), SILENCE * 4);
        assert_eq!(Relay::handshake_bound(9, &Pace::default()), SILENCE * 4);
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let pace = Pace::default();
            let timeouts = Cell::new(0);
            let bound = Duration::from_millis(10);
            for count in 1..=2 {
                let silent = Relay::bounded_handshake(
                    pending(),
                    bound,
                    &timeouts,
                    &pace,
                );
                let error = silent.await.err().unwrap();
                assert_eq!(*error.kind(), ErrorKind::TimedOut);
                assert_eq!(timeouts.get(), count);
            }
            let refused = ready(Err(ErrorKind::ConnectionRefused.into()));
            let refused =
                Relay::bounded_handshake(refused, bound, &timeouts, &pace);
            assert!(refused.await.is_err());
            assert_eq!(timeouts.get(), 2);
        });
    }

    /// The bounds follow the pace of the machine (ubuntu-arm64 636): a
    /// handshake of 30 s gives the next registration 120 s and a silent
    /// session 120 s, a connect of 2 s gives a connect 16 s, a fast machine
    /// keeps `SILENCE` and `CONNECT`, and no handshake takes the base past
    /// `HANDSHAKE_SPAN` times `SILENCE`.
    #[test]
    fn the_bounds_follow_the_pace_of_the_machine() {
        let pace = Pace::default();
        assert_eq!(pace.silence(), SILENCE);
        assert_eq!(pace.connect_bound(), CONNECT);
        pace.handshake.set(Duration::from_secs(30));
        pace.connect.set(Duration::from_secs(2));
        let bound = Relay::handshake_bound(0, &pace);
        assert_eq!(bound, Duration::from_secs(120));
        let bound = Relay::handshake_bound(2, &pace);
        assert_eq!(bound, Duration::from_secs(480));
        assert_eq!(pace.silence(), Duration::from_secs(120));
        assert_eq!(pace.connect_bound(), Duration::from_secs(16));
        pace.handshake.set(Duration::from_secs(600));
        let bound = Relay::handshake_bound(0, &pace);
        assert_eq!(bound, SILENCE * HANDSHAKE_SPAN);
    }

    #[test]
    fn auxiliary_registration_retries_while_primary_is_running() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let attempts = Cell::new(0);
            let delays = Cell::new(0);
            let timeouts = Cell::new(0);
            let primary = poll_fn(|_| {
                if attempts.get() == 2 {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            Relay::maintain_registration(
                primary,
                async |work| {
                    attempts.set(attempts.get() + 1);
                    let rejected =
                        ready(Err(ErrorKind::ConnectionRefused.into()));
                    let result = Relay::registration_round(
                        rejected,
                        &Cell::new(false),
                        Kind::Key,
                        work,
                        &timeouts,
                        &Pace::default(),
                        async |_| pending().await,
                    )
                    .await;
                    assert_eq!(result.is_ok(), attempts.get() == 2);
                },
                || {
                    delays.set(delays.get() + 1);
                    ready(Ok(()))
                },
            )
            .await
            .unwrap();
            assert_eq!(attempts.get(), 2);
            assert_eq!(delays.get(), 1);
        });
    }

    /// The registration of the key opens again inside the work the sessions
    /// beside it carry, so a key the relay never answers leaves each of them
    /// standing through every new attempt (DataPond-ARM 630: no console
    /// session opened while the key timed out every 80 s), and a stop or a
    /// new account answers `None`.
    #[test]
    fn sessions_beside_stand_while_the_key_registers_again() {
        use wasm_direct_core::error::Error;

        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let keys = Cell::new(0);
            let again = Cell::new(0);
            let beside = Cell::new(0);
            let work = async {
                let opened = Relay::persist(
                    async || {
                        keys.set(keys.get() + 1);
                        if keys.get() < 3 {
                            return Err(ErrorKind::TimedOut.into());
                        }
                        Ok(7)
                    },
                    async |error: Error| {
                        assert_eq!(*error.kind(), ErrorKind::TimedOut);
                        again.set(again.get() + 1);
                        Ok(true)
                    },
                );
                assert_eq!(opened.await.unwrap(), Some(7));
            };
            Relay::maintain_registration(
                work,
                async |work| {
                    beside.set(beside.get() + 1);
                    work.await;
                },
                || ready(Ok(())),
            )
            .await
            .unwrap();
            assert_eq!((keys.get(), again.get(), beside.get()), (3, 2, 1));
            let stopped = Relay::persist(
                async || Result::<(), Error>::Err(ErrorKind::TimedOut.into()),
                async |_| Ok(false),
            );
            assert!(stopped.await.unwrap().is_none());
        });
    }

    /// A session that hears the relay within each wait stays, and the first
    /// wait that passes without a word of the relay ends it with
    /// `TimedOut`, the end of a session the relay lists but no longer
    /// carries (DataPond-ARM 624).
    #[test]
    fn a_silent_session_ends_to_register_again() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let every = Duration::from_millis(40);
            let heard = Cell::new(true);
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let tx = queue.tx.detach();
            // The owner that stopped taking its queue (626) never answers.
            let stuck =
                pending::<wasm_direct_core::result::Result<Option<()>>>();
            let talking = async {
                for _ in 0..6 {
                    builtins::time::sleep(every / 4).await.unwrap();
                    heard.set(true);
                }
            };
            let watched =
                Relay::watched(stuck, &heard, tx, every, None, pending());
            let silent = match select(pin!(watched), pin!(talking)).await {
                Either::Left(_) => panic!("a session that hears ended"),
                Either::Right(((), watched)) => watched.await,
            };
            assert_eq!(*silent.unwrap_err().kind(), ErrorKind::TimedOut);
            // The owner that takes its queue (627) hears the end, shuts what
            // it holds and answers its own outcome.
            let shut = Cell::new(false);
            let taking = async {
                let Message::End(Err(silent)) = queue.rx.next().await? else {
                    panic!("a silent session stayed");
                };
                assert_eq!(*silent.kind(), ErrorKind::TimedOut);
                shut.set(true);
                Err::<Option<()>, _>(silent)
            };
            let ended =
                Relay::watched(taking, &heard, tx, every, None, pending());
            let ended = ended.await;
            assert!(shut.get(), "the owner was left where it stood");
            assert_eq!(*ended.unwrap_err().kind(), ErrorKind::TimedOut);
            let owned =
                Relay::watched(ready(Ok(Some(()))), &heard, tx, every, None, pending());
            assert_eq!(owned.await.unwrap(), Some(()));
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
        });
    }

    /// A session whose word of the relay comes within a heartbeat after a
    /// wait that passed silent stays (ubuntu-arm64 628: the loop stood under
    /// TCG while the heartbeats waited on the socket).
    #[test]
    fn a_late_word_keeps_the_session() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let every = Duration::from_millis(90);
            let heard = Cell::new(true);
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let tx = queue.tx.detach();
            let stuck =
                pending::<wasm_direct_core::result::Result<Option<()>>>();
            let late = async {
                builtins::time::sleep(every * 2 + every / 6).await.unwrap();
                heard.set(true);
                for _ in 0..6 {
                    builtins::time::sleep(every / 4).await.unwrap();
                    heard.set(true);
                }
            };
            let watched =
                Relay::watched(stuck, &heard, tx, every, None, pending());
            match select(pin!(watched), pin!(late)).await {
                Either::Left(_) => panic!("a late word ended the session"),
                Either::Right(((), _)) => {}
            }
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
        });
    }

    /// The wait between sessions answers each task an owner left where it
    /// stood, so its loopback stream ends (627).
    #[test]
    fn the_wait_answers_the_tasks_left() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let answer = pipe::pipe2(ANSWER).await.unwrap();
            let tx = queue.tx.detach();
            let bytes = Vec::from(*b"left");
            tx.send(Message::Answer(1, bytes, answer.tx.detach()))
                .await
                .unwrap();
            tx.send(Message::Finish(1, answer.tx.detach())).await.unwrap();
            tx.send(Message::Stop).await.unwrap();
            let mut hand = false;
            let waited = Relay::wait(&queue.rx, None, &mut hand).await;
            assert!(waited.unwrap().is_none());
            let broken = answer.rx.next().await.unwrap().unwrap_err();
            assert_eq!(*broken.kind(), ErrorKind::BrokenPipe);
            assert!(answer.rx.next().await.unwrap().unwrap().is_none());
            answer.rx.close().await.unwrap();
            answer.tx.close().await.unwrap();
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
        });
    }

    #[test]
    fn a_closed_stream_reply_keeps_registration_retrying() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let answer = pipe::pipe2(ANSWER).await.unwrap();
            let account = User {
                email: None,
                issuer: String::new(),
                key: None,
                name: None,
                sub: String::new(),
                username: None,
            };
            queue
                .tx
                .send(Message::Answer(1, Vec::new(), answer.tx.detach()))
                .await
                .unwrap();
            queue
                .tx
                .send(Message::Finish(1, answer.tx.detach()))
                .await
                .unwrap();
            queue.tx.send(Message::Retry).await.unwrap();
            answer.rx.close().await.unwrap();

            let mut hand = false;
            let next = Relay::wait(&queue.rx, Some(account.clone()), &mut hand)
                .await
                .unwrap()
                .unwrap();
            assert!(Relay::same(&next, &account));
            assert!(!hand);

            answer.tx.close().await.unwrap();
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
        });
    }

    #[test]
    fn a_closed_stream_reply_leaves_other_streams_reachable() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let closed = pipe::pipe2(ANSWER).await.unwrap();
            let open = pipe::pipe2(ANSWER).await.unwrap();
            closed.rx.close().await.unwrap();

            Relay::reply(closed.tx.detach(), Ok(None)).await.unwrap();
            Relay::reply(open.tx.detach(), Ok(Some(Vec::from([1]))))
                .await
                .unwrap();
            assert_eq!(
                open.rx.next().await.unwrap().unwrap(),
                Some(Vec::from([1]))
            );

            closed.tx.close().await.unwrap();
            open.rx.close().await.unwrap();
            open.tx.close().await.unwrap();
        });
    }

    #[test]
    fn a_late_account_change_survives_the_watchdog_shutdown() {
        use super::consts::ENDED;

        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let local =
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            let socket = builtins::socket::bind_udp(local).await.unwrap();
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let heard = Cell::new(true);
            let owning = async {
                assert!(matches!(queue.rx.next().await?, Message::End(_)));
                builtins::time::sleep(ENDED + ENDED / 2).await?;
                Ok(Some(()))
            };
            let missing = ready(Err(ErrorKind::NotFound.into()));

            let next = Relay::watched(
                owning,
                &heard,
                queue.tx.detach(),
                SILENCE,
                Some(socket.as_raw_fd()),
                missing,
            )
            .await;

            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
            socket.close().await.unwrap();
            assert_eq!(next.unwrap(), Some(()));
        });
    }

    #[test]
    fn local_session_fault_does_not_wait_for_a_relay_close_forever() {
        use super::{Sender, consts::ENDED};
        use wasm_direct_tls::{client, record::Record};

        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let local =
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            // An unconnected socket cannot acknowledge the closing frame.
            let socket = builtins::socket::bind_udp(local).await.unwrap();
            let record = Record::new(&Default::default()).unwrap();
            let sender = Sender::new(client::sender::Sender::new(
                socket.as_raw_fd(),
                record,
            ));
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            queue.tx.send(Message::Packet(Vec::new())).await.unwrap();
            let error = {
                let mut stopped = false;
                let mut owner = pin!(Relay::own(
                    &queue.rx, sender, queue.tx.detach(), local, Kind::Key,
                    &mut stopped, None,
                ));
                let bound = pin!(builtins::time::sleep(ENDED * 2));
                match select(owner.as_mut(), bound).await {
                    Either::Left((result, _)) => result.err().unwrap(),
                    Either::Right(_) => {
                        queue.tx.send(Message::End(Ok(()))).await.unwrap();
                        let _ = owner.await;
                        panic!("relay session still waiting after the close deadline");
                    }
                }
            };
            assert_eq!(*error.kind(), ErrorKind::InvalidData);
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
            socket.close().await.unwrap();
        });
    }

    #[test]
    fn session_drain_preserves_account_change_and_stop() {
        let runtime = RuntimeBuilder::try_default()
            .unwrap()
            .build_local()
            .unwrap();
        runtime.block_on(async {
            let queue = pipe::pipe2(QUEUE).await.unwrap();
            let answer = pipe::pipe2(ANSWER).await.unwrap();
            let account = User {
                email: None,
                issuer: String::new(),
                key: None,
                name: None,
                sub: String::new(),
                username: None,
            };
            let newer = User {
                sub: format!("{QUEUE}"),
                ..account.clone()
            };
            let tx = &queue.tx;
            tx.send(Message::Account(account)).await.unwrap();
            tx.send(Message::Account(newer.clone())).await.unwrap();
            tx.send(Message::Stop).await.unwrap();
            tx.send(Message::Answer(1, Vec::new(), answer.tx.detach()))
                .await
                .unwrap();
            tx.send(Message::Finish(1, answer.tx.detach()))
                .await
                .unwrap();

            let mut next = None;
            let mut stopped = false;
            {
                let drained = Relay::drain(&queue.rx, &mut next, &mut stopped);
                let answered = async {
                    let broken = answer.rx.next().await.unwrap().unwrap_err();
                    assert_eq!(*broken.kind(), ErrorKind::BrokenPipe);
                    assert!(answer.rx.next().await.unwrap().unwrap().is_none());
                };
                assert!(matches!(
                    select(pin!(answered), pin!(drained)).await,
                    Either::Left(_)
                ));
            }
            assert!(stopped);
            assert_eq!(next.unwrap().sub, newer.sub);
            answer.rx.close().await.unwrap();
            answer.tx.close().await.unwrap();
            queue.rx.close().await.unwrap();
            queue.tx.close().await.unwrap();
        });
    }

    // 교시: "그 어떤 거부, 대기, 금지, 미지원, 권한부족 따위가 코드 수준에서
    // 존재할 수 없다." and "릴레이: 신원증명 및 다른 컨트롤러를 중계."
    /// The gate passes the request line of the mint with 128 lowercase hex
    /// digits, and every other line, a target with a query, a digit too many
    /// or too few, an uppercase digit, another method and the `POST` of the
    /// key included, leaves as `CLOSE`.
    #[test]
    fn request_lines_of_the_gate() {
        let mint = "0123456789abcdef".repeat(8);
        let head = format!("GET /v1/account/mint/{mint} HTTP/1.1\r\nhost: a");
        assert!(gated(head.as_bytes()));
        let upper = mint.to_uppercase();
        let short = &mint[1..];
        let closed = [
            format!("GET /v1/account/mint/{mint}?a=b HTTP/1.1\r\n"),
            format!("GET /v1/account/mint/{mint}0 HTTP/1.1\r\n"),
            format!("GET /v1/account/mint/{short} HTTP/1.1\r\n"),
            format!("GET /v1/account/mint/{upper} HTTP/1.1\r\n"),
            format!("POST /v1/account/mint/{mint} HTTP/1.1\r\n"),
            String::from("GET /v1/account/key HTTP/1.1\r\n"),
            String::from("POST /v1/account/key HTTP/1.1\r\n\r\n"),
            String::from("POST /v1/account/key/a HTTP/1.1\r\n"),
            String::from("GET /v1/workspace HTTP/1.1\r\n"),
            String::from("GET /v1/account HTTP/1.1\r\n"),
            String::new(),
        ];
        for head in closed {
            assert!(!gated(head.as_bytes()), "{head}");
        }
    }

    // 교시: "당연하겠지만, 유효한 사용자 검증은 각 로컬 컨트롤러에서 한다."
    /// The session of the subject reads the access token of the console from
    /// its header in any case of its name, and a head without that header,
    /// with another scheme or with the header after the end of the head
    /// names none.
    #[test]
    fn access_token_of_the_console() {
        let heads: [(&str, Option<&str>); 5] = [
            (
                "GET / HTTP/1.1\r\nX-Controller-Authorization: Bearer a.b\r\n",
                Some("a.b"),
            ),
            (
                "GET / HTTP/1.1\r\nx-controller-authorization:Bearer c\r\n\r\n",
                Some("c"),
            ),
            ("GET / HTTP/1.1\r\nAuthorization: Bearer d\r\n\r\n", None),
            (
                "GET / HTTP/1.1\r\nX-Controller-Authorization: Basic e\r\n",
                None,
            ),
            (
                "GET / HTTP/1.1\r\n\r\nX-Controller-Authorization: Bearer f",
                None,
            ),
        ];
        for (head, token) in heads {
            assert_eq!(bearer(head.as_bytes()), token, "{head}");
        }
    }

    /// A request of the console reaches the local HTTP owner through the
    /// registration: `GET /remote/<key>/v1/info` at the relay under the
    /// token of the account of this run (its subject ends with 8 random
    /// bytes drawn through eDMA, so each parallel or consecutive run and the
    /// workspace case hold tokens of their own) answers 200 with the
    /// identity the local HTTP owner of the case sends from a port of its
    /// own (the http and workspace cases bind theirs beside it on the
    /// parallel harness); the case serves its one local connection to the
    /// end in place and answers through `Http::ok` as the controller does, so
    /// the answer names `close` for the relay request and the proxy in front
    /// of the relay keeps zero connections behind it, and the case ends the
    /// session through `Relay::session` once the answer arrived: the closing
    /// frame of the controller, the closing frame of the relay, then the
    /// descriptor closes, so every eDMA read of the session completes.
    #[test]
    fn identity_through_the_relay() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let key = identity.info().id.clone();
            let body = identity.info().to_json_bytes().await.unwrap();
            let resolver = Resolver::open().await.unwrap();
            let trust = Trust::open().await.unwrap();
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                key: None,
                name: None,
                sub: format!("relay-case-{key}-{run:016x}"),
                username: None,
            };
            let router = StaticHttpRouter::<()>::default();
            let local = SocketAddr::from(([127, 0, 0, 1], 17_327));
            let mut server = HttpServer::bind_with_router(local, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/v1/info$");
            let served = body.clone();
            server.register((), route, move || {
                let body = served.clone();
                Some(move |handle: HttpHandle| {
                    let body = body.clone();
                    async move { Http::ok(handle).await?.body(body).await }
                })
            });
            let wss = Relay::connect(&trust, &key, &user).await;
            let wss = wss.unwrap();
            let serving = async {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_many(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let fetch = async {
                let addresses = resolver.resolve(RELAY).await?;
                let address = SocketAddrV4::new(addresses[0], PORT);
                let path = format!("/remote/{key}/v1/info");
                let token = Relay::token(&user);
                let request = HttpRequest {
                    method: "GET",
                    host: RELAY,
                    path: &path,
                    headers: &[("authorization", &token)],
                    body: &[],
                };
                let address = SocketAddr::V4(address);
                Response::fetch(address, &trust, request).await
            };
            let both = join(serving, fetch);
            let relayed = Relay::session(wss, local, both).await;
            let (served, answer) = relayed.unwrap();
            served.unwrap();
            let answer = answer.unwrap();
            assert_eq!(answer.status, 200);
            assert_eq!(answer.body, body);
        })
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// The registration of the release that follows takes the streams of
    /// the relay from the registration before it: a second registration
    /// under the key and the token of the first, made while the first
    /// session stands (the release that follows registers ahead of its stop
    /// of the controller before it), then the end of the first session
    /// through its closing frame, and then `GET /remote/<key>/v1/info` at
    /// the relay answers 200 with the identity the local HTTP owner of the
    /// case serves behind the second session.
    #[test]
    fn registration_handed_to_the_release_that_follows() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let identity = Identity::read().await.unwrap();
            let key = identity.info().id.clone();
            let body = identity.info().to_json_bytes().await.unwrap();
            let resolver = Resolver::open().await.unwrap();
            let trust = Trust::open().await.unwrap();
            let mut run = 0_u64.to_ne_bytes();
            builtins::clock::fill_random(&mut run).await.unwrap();
            let run = u64::from_ne_bytes(run);
            let user = User {
                email: None,
                issuer: String::from("https://auth.mobilex.kr/realms/test"),
                key: None,
                name: None,
                sub: format!("relay-handover-{key}-{run:016x}"),
                username: None,
            };
            let router = StaticHttpRouter::<()>::default();
            let local = SocketAddr::from(([127, 0, 0, 1], 17_333));
            let mut server = HttpServer::bind_with_router(local, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/v1/info$");
            let served = body.clone();
            server.register((), route, move || {
                let body = served.clone();
                Some(move |handle: HttpHandle| {
                    let body = body.clone();
                    async move { Http::ok(handle).await?.body(body).await }
                })
            });
            let before = Relay::connect(&trust, &key, &user).await;
            let before = before.unwrap();
            let after = Relay::connect(&trust, &key, &user).await;
            let after = after.unwrap();
            let ended = Relay::session(before, local, async {}).await;
            ended.unwrap();
            let serving = async {
                let fd = server.accept().await?.unwrap();
                server.handle_raw_many(fd.as_raw_fd()).await;
                fd.close().await?;
                server.close().await
            };
            let fetch = async {
                let addresses = resolver.resolve(RELAY).await?;
                let address = SocketAddrV4::new(addresses[0], PORT);
                let path = format!("/remote/{key}/v1/info");
                let token = Relay::token(&user);
                let request = HttpRequest {
                    method: "GET",
                    host: RELAY,
                    path: &path,
                    headers: &[("authorization", &token)],
                    body: &[],
                };
                let address = SocketAddr::V4(address);
                Response::fetch(address, &trust, request).await
            };
            let both = join(serving, fetch);
            let relayed = Relay::session(after, local, both).await;
            let (served, answer) = relayed.unwrap();
            served.unwrap();
            let answer = answer.unwrap();
            assert_eq!(answer.status, 200);
            assert_eq!(answer.body, body);
        })
    }
}
