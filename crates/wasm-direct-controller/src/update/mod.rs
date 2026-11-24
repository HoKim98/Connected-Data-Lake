//! The automatic update of the controller.

mod consts;

use alloc::{format, string::String, vec, vec::Vec};
use core::{
    future,
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
    time::Duration,
};

use serde::Deserialize;
use wasm_direct_core::{
    builtins::{self, pipe, process, socket, time},
    clap::{
        Arg, ArgAction, ArgMatches, Command, Id, parser::ValueSource,
        value_parser,
    },
    digest::{SHA256, digest},
    error::ErrorKind,
    fd::{OwnedFd, RawFd},
    fs::{self, File, FileOptions},
    futures::future::{Either, select},
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    primitive::U64Primitive,
    result::Result,
    serde::BytesDeserialize,
};
#[cfg(unix)]
use wasm_direct_core::{error::Error, fd::AsRawFd};
use wasm_direct_dns::resolver::Resolver;
use wasm_direct_http::{
    HttpClient,
    wire::{HttpRequest, ResponseDecoder},
};
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
use wasm_direct_http::{HttpHandle, HttpResponse};
use wasm_direct_tls::{response::Response, trust::Trust};

use crate::args::Args;
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
use crate::http::Http;

#[cfg(unix)]
use self::consts::EXECUTABLE_MODE;
#[cfg(not(target_os = "linux"))]
use self::consts::NAME;
#[cfg(not(target_os = "windows"))]
use self::consts::WAIT;
use self::consts::{
    ARCH, CLOSED, CONTROLLER, DIRECTORY, DIRECTORY_ENV, DIRECTORY_ID, ENV, GET,
    HOST, ID, KIND, LOCATION, LOGS_ID, LONG, MANIFEST, OK, PERIOD, PERIOD_ENV,
    PERIOD_ID, PLATFORM, PORT, QUEUE, RELEASE, RUNNING, SCHEME, SETTINGS_ID,
    STOP, TEMPORARY_REDIRECT,
};
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
use self::consts::{
    ASUSER, COMMAND, CONSOLE, HAND, LAUNCHCTL, SESSION, SHELL, TAKEOVER, TRAY,
    TRUE,
};
#[cfg(target_os = "linux")]
use self::consts::{EXECUTABLE, PID_ENV, PID_ID, PROCESS};

/// One row of the manifest of the releases at `get.mobilex.kr`: the kind of
/// its program, the platform and the architecture it runs on, the SHA-256 of
/// its bytes in lowercase hex and the URL of those bytes, each one empty
/// where the row leaves it out, so a row of another kind, of a later
/// platform or of a later field keeps the read of the whole manifest.
/// The query of the hand into a session: the user ID of the console user
/// whose launch agent asks it.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
#[derive(Deserialize)]
struct Session {
    uid: u32,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    arch: String,
    kind: String,
    platform: String,
    sha256: String,
    url: String,
}

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위 주기로
// 버전을 확인해 무중단 롤아웃을 한다. 이때 버전값은 당연하겠지만 콘솔에
// 하드코딩해선 안 된다. 넓게 보면, get.mobilex.kr 가 새 버전을 k8s
// deployment 방식으로 롤아웃하면, 전세계의 컨트롤러들이 이를 주기적으로 확인해
// 스스로를 롤아웃하는 방식이다. 물론 지금은 모든 기능의 구현과 최적화를
// 마치지 않았으므로, 30초 단위로 버전을 확인하게 하는 등 빠른 무중단 롤아웃
// 환경을 구축할 수 있다." and "동기화나 lock 이 필요한 모든 작업은 lock 이
// 아니라 wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
/// The update owner of the controller: it names its own release by the
/// SHA-256 of the executable it runs, reads the manifest of the releases at
/// `get.mobilex.kr` once at its start and then once in each period, and
/// takes the row of the controller for its platform and architecture whose
/// SHA-256 differs from its own as the release that follows it, whose bytes
/// it writes into its temporary directory once they carry that SHA-256, and
/// starts that release with the arguments of this controller. A controller
/// that starts while another serves at the local address connects to that
/// one before its own local HTTP owner binds its listening socket beside
/// it, and hands it the stop at `/v1/stop` over that connection once its own
/// owners stand, so the local address answers through the whole handover.
/// It asks the name servers of the machine, read again in each period,
/// through `Resolver` and anchors
/// the TLS connection in the certificate authorities of the machine through
/// `Trust`. The switch `--update` turns it on, `--update-period` names the
/// seconds of its period, 1800 by default, and `--update-directory` its
/// temporary directory, that of the process by default; between two reads
/// it waits on the eDMA sleep of wasm-direct-core beside the eDMA recv of
/// its pipe, so the scheduler gives it zero CPU, and its stop on that pipe
/// ends it.
pub struct Update {
    arguments: Vec<String>,
    directory: PathBuf,
    log: TypedTx<String, RawFd>,
    period: Duration,
    predecessor: Option<OwnedFd>,
    queue: TypedPipe2<Option<()>>,
}

impl Update {
    /// Adds the switch `--update` of the subsystem, its period
    /// `--update-period` of at least one second and its temporary directory
    /// `--update-directory`, each also taken from its environment value
    /// (`WASM_DIRECT_CONTROLLER_UPDATE`,
    /// `WASM_DIRECT_CONTROLLER_UPDATE_PERIOD`, and `TMPDIR` on Linux and
    /// macOS or `TEMP` on Windows), and on Linux the PID file of its service
    /// unit `--update-pid-file`, taken from the `PIDFILE` systemd hands it,
    /// to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let period = Arg::new(PERIOD_ID)
            .long(PERIOD_ID)
            .env(PERIOD_ENV)
            .value_parser(value_parser!(u64).range(1..))
            .default_value(PERIOD);
        let directory = Arg::new(DIRECTORY_ID)
            .long(DIRECTORY_ID)
            .env(DIRECTORY_ENV)
            .default_value(DIRECTORY);
        let command = command.arg(switch).arg(period).arg(directory);
        cfg_select! {
            target_os = "linux" => {
                command.arg(Arg::new(PID_ID).long(PID_ID).env(PID_ENV))
            }
            _ => command,
        }
    }

    /// Opens the pipe of the update owner through one eDMA work when the
    /// switch stands in `switches`, and on Linux writes the process ID of the
    /// controller into the PID file of its service unit when `switches` names
    /// one, else answers `None`; the release that follows takes the paths of
    /// `args` and every switch of `switches`, and the owner hands each line
    /// of its faults to the log owner through `log`.
    pub async fn open(
        args: &Args,
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let arguments = Self::arguments(args, switches);
        let directory = switches.get_one::<String>(DIRECTORY_ID);
        let directory = directory.map_or(DIRECTORY, String::as_str);
        let directory = PathBuf::try_from(directory)?;
        let period = switches.get_one::<u64>(PERIOD_ID).copied();
        let period = Duration::from_secs(period.unwrap_or_default());
        let queue = pipe::pipe2(QUEUE).await?;
        cfg_select! {
            target_os = "linux" => {
                if let Some(path) = switches.get_one::<String>(PID_ID) {
                    Self::name(path).await?;
                }
            }
            _ => {}
        }
        Ok(Some(Self {
            arguments,
            directory,
            log,
            period,
            predecessor: None,
            queue,
        }))
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라."
    /// Connects to the controller that serves at the local address, when one
    /// answers there, ahead of the bind of the local HTTP owner, so the
    /// connection reaches that controller alone and `run` hands it the stop
    /// once the listening socket of this controller stands beside it, and
    /// answers the owner.
    pub async fn precede(mut self) -> Self {
        self.predecessor = socket::connect_tcp(CONTROLLER).await.ok();
        self
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// The stop of the owner for the root owner: it hands the owner `None`
    /// through a detached sending end of its pipe, which ends `run`.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(None).await }
    }

    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    /// Registers the hand into the session of a console user at
    /// `/v1/session` of the local HTTP owner `http`, which the launch agent
    /// of the package asks at each login of that user; the release of the
    /// hand takes the arguments of this controller with `--tray`.
    #[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
    pub fn register(&self, http: &mut Http) {
        let mut arguments = self.arguments.clone();
        let tray = format!("{LONG}{TRAY}");
        let held = arguments.contains(&tray);
        if !held {
            arguments.push(tray);
        }
        let (directory, log) = (self.directory.clone(), self.log.detach());
        http.register(SESSION, move || {
            let (arguments, directory) = (arguments.clone(), directory.clone());
            let log = log.detach();
            Some(move |handle| {
                let (arguments, directory) =
                    (arguments.clone(), directory.clone());
                Self::hand(handle, held, arguments, directory, log.detach())
            })
        })
    }

    /// Reads the manifest in each period until its stop, then closes the
    /// pipe inside the work of the owner; a fault hands its outcome to the
    /// root owner through `root`, and the owner then waits for its stop, so
    /// the stop lands on an open pipe.
    pub async fn run(mut self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let predecessor = self.predecessor.take();
        let outcome = self.serve(predecessor).await;
        if outcome.is_err() {
            root.send(outcome).await?;
            while let Ok(Some(_)) = self.queue.rx.next().await {}
        }
        let closed = self.queue.rx.close().await;
        closed.and(self.queue.tx.close().await)
    }

    /// Hands the stop to the controller before this one over `predecessor`,
    /// when it stands, and its session to this release (`console`), then
    /// reads the certificate
    /// authorities of the machine and the SHA-256 of its own executable
    /// once, then takes and starts the release that follows from the
    /// manifest and waits out the period beside the eDMA recv of its pipe
    /// and the end of that release, until its stop; a stop of the controller
    /// before this one, a read, a write or a start of the release that fails
    /// writes one warning line and leaves the controller on its release until
    /// the next period, and a stop beside that read ends it at once, its
    /// dropped eDMA works aborted.
    async fn serve(&self, predecessor: Option<OwnedFd>) -> Result<()> {
        if let Some(predecessor) = predecessor {
            match Self::hand_over(predecessor).await {
                Ok(()) => self.console().await,
                Err(error) => {
                    let line = format!(
                        "failed to stop the controller before this one: {error}"
                    );
                    let _ = self.log.send(line).await;
                }
            }
        }
        let trust = Trust::open().await?;
        let own = Self::own().await?;
        let mut successor = (None, String::new());
        let mut stopped = pin!(self.queue.rx.next());
        loop {
            let release = {
                let release = pin!(self.release(&trust, &own, &mut successor));
                match select(release, stopped.as_mut()).await {
                    Either::Left((release, _)) => release,
                    Either::Right((stopped, _)) => return stopped.map(drop),
                }
            };
            match release {
                Ok(Some(path)) => ::wasm_direct_core::tracing::info!(
                    "The release that follows the controller starts from \
                     {path:?}"
                ),
                Ok(None) => {}
                Err(error) => {
                    let line = format!(
                        "failed to take the release that follows the controller: {error}"
                    );
                    let _ = self.log.send(line).await;
                }
            }
            let waited = pin!(time::sleep(self.period));
            let ended = pin!(Self::end(successor.0));
            match select(select(waited, ended), stopped.as_mut()).await {
                Either::Left((Either::Left((waited, _)), _)) => waited?,
                Either::Left((Either::Right((ended, _)), _)) => ended?,
                Either::Right((stopped, _)) => return stopped.map(drop),
            }
        }
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Waits for the end of the release that follows the controller, which
    /// `id` names, through eDMA process waits of `WAIT` in turn while its
    /// status reads running on Linux and macOS, and stays pending while no
    /// such release runs, so the handle of a release that ends before its
    /// handover leaves at its end. On Windows one process wait holds the
    /// thread that asks it for its whole limit, the thread of the local HTTP
    /// owner that answers the stop the release that follows hands over, so
    /// there it stays pending and the status read of each period in
    /// `release` takes the handle of a release that ended.
    async fn end(id: Option<u64>) -> Result<()> {
        let Some(id) = id else {
            return future::pending().await;
        };
        cfg_select! {
            target_os = "windows" => {
                let _ = id;
                future::pending().await
            }
            _ => {
                while process::wait(id, WAIT).await.is_err() {
                    if process::status(id).await? != RUNNING {
                        break;
                    }
                }
                Ok(())
            }
        }
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다. 특히, 프로세스를 eDMA 없이 직접
    // 생성하는 행위는 부정행위로 간주한다."
    /// Takes the release that follows the controller into its temporary
    /// directory and starts it through the eDMA process start of
    /// wasm-direct-core with the arguments of this controller, the
    /// temporary directory as its working directory and its standard
    /// streams closed, answering its path, or `None` when the manifest names
    /// no release beside its own, while the release `successor` names by
    /// its handle and its SHA-256 still runs, or when that release ended
    /// before its handover, since its handover ends this controller; it
    /// reads the name servers of the machine at each read of the manifest,
    /// so a change of the hosts file or the name servers after the start
    /// reaches the next period; the
    /// handle of a release that ended leaves first with one warning line,
    /// so a release that falls short of its handover starts once and the
    /// controller stays on its own release.
    async fn release(
        &self,
        trust: &Trust,
        own: &str,
        successor: &mut (Option<u64>, String),
    ) -> Result<Option<PathBuf>> {
        if let Some(id) = successor.0 {
            let status = process::status(id).await?;
            if status == RUNNING {
                return Ok(None);
            }
            process::release(id).await?;
            successor.0 = None;
            let line = format!(
                "the release that follows the controller ended with {status} \
                 before its handover"
            );
            let _ = self.log.send(line).await;
        }
        let resolver = Resolver::open().await?;
        let Some(row) = Self::follower(&resolver, trust, own).await? else {
            return Ok(None);
        };
        if row.sha256 == successor.1 {
            return Ok(None);
        }
        let path = self.download(&resolver, trust, &row).await?;
        let arguments = self.arguments.iter().map(String::as_str);
        let arguments: Vec<_> = arguments.collect();
        let directory = &self.directory;
        let id = process::spawn(&path, &arguments, directory, CLOSED, CLOSED);
        *successor = (Some(id.await?), row.sha256);
        Ok(Some(path))
    }

    /// Hands the stop at `/v1/stop` to the controller before this one over
    /// the connection `predecessor` that `precede` made to it, and closes
    /// that connection; a status other than 200 answers a fault.
    async fn hand_over(predecessor: OwnedFd) -> Result<()> {
        let mut predecessor = HttpClient::from_fd(predecessor);
        let request = predecessor.post(STOP).send().await?;
        let status = request.response().await?.status();
        predecessor.close().await?;
        if status != OK {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Answers 200 and then starts the release of this controller with
    /// `arguments` inside the gui domain of the user the query of `handle`
    /// names, through `/bin/launchctl asuser` (`start`), so the launch agent
    /// holds its answer before that release hands this controller the stop
    /// through `precede`, and one controller serves with its menu bar on the
    /// screen of that user; a fault of that start writes one warning line. A
    /// controller that `held` its menu bar already starts `TRUE` alone, so
    /// the asking again of one login starts zero more, and an asuser start
    /// that ends within `HAND` with a fault (141 in the bootstrap of an ended
    /// session) connects to the socket `TAKEOVER` before its answer, so
    /// launchd starts the launch daemon of the controller in the system
    /// domain, which takes the stop of this one and hands its release into
    /// the session (`console`).
    #[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
    async fn hand(
        handle: HttpHandle,
        held: bool,
        arguments: Vec<String>,
        directory: PathBuf,
        log: TypedTx<String, RawFd>,
    ) -> Result<HttpResponse> {
        let Session { uid } = handle.query()?;
        let (uid, executable) = (format!("{uid}"), Self::executable()?);
        if !held {
            let mut line = vec![ASUSER, &*uid, &**executable];
            line.extend(arguments.iter().map(String::as_str));
            let answered = Http::ok(handle).await?.send().await;
            if let Err(error) = Self::start(LAUNCHCTL, &line, &directory).await
            {
                let line = format!(
                    "failed to hand the controller into the session: {error}"
                );
                let _ = log.send(line).await;
            }
            return answered;
        }
        let line = [ASUSER, &*uid, TRUE];
        if !Self::start(LAUNCHCTL, &line, &directory).await? {
            let takeover = PathBuf::try_from(TAKEOVER)?;
            socket::connect_unix(&takeover).await?.close().await?;
        }
        Http::ok(handle).await?.send().await
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Starts `program` with `line` in `directory` with its standard streams
    /// closed through the eDMA process start of wasm-direct-core, waits for
    /// its end within `HAND` and releases it; answers false for a start that
    /// ended within `HAND` with a status other than 0.
    #[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
    async fn start(
        program: &str,
        line: &[&str],
        directory: &PathBuf,
    ) -> Result<bool> {
        let id = process::spawn(program, line, directory, CLOSED, CLOSED);
        let id = id.await?;
        let ended = process::wait(id, HAND).await.is_ok();
        let status = process::status(id).await?;
        process::release(id).await?;
        Ok(!ended || status == 0)
    }

    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    /// Starts the release of a controller without `--tray`, which took the
    /// stop of the controller before it, inside the gui domain of the console
    /// user through `SHELL` `CONSOLE` by the eDMA process start of
    /// wasm-direct-core, as `hand` does for the launch agent, so an install
    /// over the controller of a session and the takeover of an ended one
    /// leave one controller with its menu bar; a fault writes one warning
    /// line.
    async fn console(&self) {
        cfg_select! {
            all(feature = "http", feature = "tray", target_os = "macos") => {
                let tray = format!("{LONG}{TRAY}");
                if self.arguments.contains(&tray) {
                    return;
                }
                let started = async {
                    let executable = Self::executable()?;
                    let mut line = vec![COMMAND, CONSOLE, SHELL, &**executable];
                    line.extend(self.arguments.iter().map(String::as_str));
                    line.push(&tray);
                    Self::start(SHELL, &line, &self.directory).await
                };
                if let Err(error) = started.await {
                    let line = format!(
                        "failed to hand the controller into the session of \
                         the console user: {error}"
                    );
                    let _ = self.log.send(line).await;
                }
            }
            _ => {}
        }
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// Writes the process ID of the controller, which the link of procfs
    /// names, into the PID file `path` of its service unit through eDMA
    /// works, so systemd takes this controller as the main process of the
    /// unit once the controller before it ends, and keeps every process of
    /// the unit; a short write answers a fault.
    #[cfg(target_os = "linux")]
    async fn name(path: &str) -> Result<()> {
        let id = builtins::fs::read_link(&PathBuf::try_from(PROCESS)?).await?;
        let options = FileOptions::default().create().truncate();
        let options = options.no_follow().write_only();
        let file = File::open(&PathBuf::try_from(path)?, options).await?;
        let written = file.write_all(id.as_bytes()).await;
        let closed = file.close().await;
        if written? != id.len().to_u64() {
            return Err(ErrorKind::WriteZero.into());
        }
        closed
    }

    /// The arguments of the release that follows: the paths of `args` and
    /// each switch of `switches` that the command line names, with its
    /// value, so the release runs every subsystem of this controller; the
    /// values of the environment reach it through the environment it takes
    /// from this controller.
    fn arguments(args: &Args, switches: &ArgMatches) -> Vec<String> {
        let [settings, logs]: [&str; 2] = [&args.settings, &args.logs];
        let mut arguments = vec![
            format!("{LONG}{SETTINGS_ID}"),
            String::from(settings),
            format!("{LONG}{LOGS_ID}"),
            String::from(logs),
        ];
        for id in switches.ids().map(Id::as_str) {
            if switches.value_source(id) != Some(ValueSource::CommandLine) {
                continue;
            }
            arguments.push(format!("{LONG}{id}"));
            if let Ok(Some(value)) = switches.try_get_one::<String>(id) {
                arguments.push(value.clone());
            } else if let Ok(Some(value)) = switches.try_get_one::<u64>(id) {
                arguments.push(format!("{value}"));
            }
        }
        arguments
    }

    /// Answers the response of `GET` of `path` on `host` over one TLS
    /// connection to the first IPv4 address the name servers name for it,
    /// its body read into `decoder`.
    async fn fetch(
        resolver: &Resolver,
        trust: &Trust,
        host: &str,
        path: &str,
        decoder: ResponseDecoder,
    ) -> Result<Response> {
        let addresses = resolver.resolve(host).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        let address = SocketAddr::V4(SocketAddrV4::new(*address, PORT));
        let request = HttpRequest {
            method: GET,
            host,
            path,
            headers: &[],
            body: &[],
        };
        Response::fetch_into(address, trust, request, decoder).await
    }

    /// Reads the manifest of the releases at `get.mobilex.kr` over one TLS
    /// connection and answers the row of the controller for the platform and
    /// the architecture of the machine whose SHA-256 differs from `own`, or
    /// `None` when that row names `own` or stands absent.
    async fn follower(
        resolver: &Resolver,
        trust: &Trust,
        own: &str,
    ) -> Result<Option<Row>> {
        let decoder = ResponseDecoder::new();
        let response = Self::fetch(resolver, trust, HOST, MANIFEST, decoder);
        let response = response.await?;
        let rows: Vec<Row> = response.body.parse_json_bytes().await?;
        let mut rows = rows.into_iter();
        let row = rows.find(|row| {
            (&*row.kind, &*row.platform, &*row.arch) == (KIND, PLATFORM, ARCH)
        });
        Ok(row.filter(|row| row.sha256 != own))
    }

    /// Reads the bytes of the release of `row` from its URL, following the
    /// `307` of a release deployment to its blob on the same host, checks
    /// them against the SHA-256 of `row`, and writes them through one eDMA
    /// write into a new file of the temporary directory named by the kind
    /// and the SHA-256 of the release, with the rights of an executable on
    /// Linux and macOS, answering its path; a file of that name in the
    /// directory leaves first, so the exclusive create makes the file the
    /// owner's own and a link in its place answers a fault. The body of each
    /// response holds up to `RELEASE` bytes.
    async fn download(
        &self,
        resolver: &Resolver,
        trust: &Trust,
        row: &Row,
    ) -> Result<PathBuf> {
        let url = row.url.strip_prefix(SCHEME);
        let url = url.ok_or(ErrorKind::InvalidInput)?;
        let (host, path) = url.split_at(url.find('/').unwrap_or(url.len()));
        let decoder = || ResponseDecoder::with_body_capacity(RELEASE);
        let response = Self::fetch(resolver, trust, host, path, decoder());
        let mut response = response.await?;
        if response.status == TEMPORARY_REDIRECT {
            let mut headers = response.headers.iter();
            let place = headers.find(|(name, _)| name == LOCATION);
            let (_, place) = place.ok_or(ErrorKind::InvalidData)?.clone();
            let moved = Self::fetch(resolver, trust, host, &place, decoder());
            response = moved.await?;
        }
        if response.status != OK || Self::hex(&response.body) != row.sha256 {
            return Err(ErrorKind::InvalidData.into());
        }
        let path = self.directory.join(&format!("{KIND}-{}", row.sha256));
        match builtins::fs::unlink(&path).await {
            Err(error) if *error.kind() != ErrorKind::NotFound => {
                return Err(error);
            }
            _ => {}
        }
        let options = FileOptions::default().create().exclusive();
        let options = options.no_follow().write_only();
        let file = File::open(&path, options).await?;
        let written = file.write_all(&response.body).await;
        let rights = cfg_select! {
            unix => Self::rights(&file),
            _ => Ok(()),
        };
        let closed = file.close().await;
        if written? != response.body.len().to_u64() {
            return Err(ErrorKind::WriteZero.into());
        }
        rights.and(closed).map(|()| path)
    }

    /// Gives `file` the rights of an executable through fchmod(2) of the os
    /// item of its platform; a failure answers the error of the kernel.
    #[cfg(unix)]
    fn rights(file: &File) -> Result<()> {
        let fd = file.as_raw_fd();
        // SAFETY: `fd` names the descriptor `file` holds open past the call.
        let set = cfg_select! {
            target_os = "linux" => unsafe {
                crate::os::linux::fchmod(fd, EXECUTABLE_MODE.into())
            },
            target_os = "macos" => unsafe {
                crate::os::macos::fchmod(fd, EXECUTABLE_MODE)
            },
        };
        if set != 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    /// The SHA-256 of `bytes` in lowercase hex.
    fn hex(bytes: &[u8]) -> String {
        let sum = digest(&SHA256, bytes);
        let sum = sum.as_ref().iter();
        sum.map(|byte| format!("{byte:02x}")).collect()
    }

    /// The SHA-256 in lowercase hex of the executable of the controller,
    /// read whole through one eDMA work.
    async fn own() -> Result<String> {
        let bytes = fs::read(&Self::executable()?).await?;
        Ok(Self::hex(&bytes))
    }

    /// The path of the executable of the controller: the link of procfs on
    /// Linux, the path dyld keeps on macOS and the path the loader keeps on
    /// Windows, each through its os item.
    fn executable() -> Result<PathBuf> {
        cfg_select! {
            target_os = "linux" => PathBuf::try_from(EXECUTABLE),
            target_os = "macos" => {
                let mut name = [0; NAME];
                let mut size = u32::try_from(NAME).unwrap_or(u32::MAX);
                let named = unsafe {
                    crate::os::macos::_NSGetExecutablePath(
                        name.as_mut_ptr(),
                        &mut size,
                    )
                };
                if named != 0 {
                    return Err(ErrorKind::InvalidFilename.into());
                }
                let name = unsafe { core::ffi::CStr::from_ptr(name.as_ptr()) };
                PathBuf::try_from(name.to_str()?)
            }
            windows => {
                let mut name = [0; NAME];
                let length = unsafe {
                    crate::os::windows::GetModuleFileNameW(
                        core::ptr::null_mut(),
                        name.as_mut_ptr(),
                        u32::try_from(NAME).unwrap_or(u32::MAX),
                    )
                };
                let length = usize::try_from(length).unwrap_or(NAME);
                let name = name.get(..length).unwrap_or_default();
                if name.is_empty() || name.len() == NAME {
                    return Err(ErrorKind::InvalidFilename.into());
                }
                let name = char::decode_utf16(name.iter().copied());
                let name: Option<String> = name.map(|unit| unit.ok()).collect();
                PathBuf::try_from(name.ok_or(ErrorKind::InvalidFilename)?)
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, string::String, vec::Vec};
    use core::{net::SocketAddr, time::Duration};

    use wasm_direct_core::{
        RuntimeBuilder,
        builtins::{self, pipe, process, time},
        clap::Command,
        default::TryDefault,
        fd::AsRawFd,
        fs,
        futures::future::join,
        path::PathBuf,
        pipe::TypedPipe2,
        print::println,
        result::Result,
        serde::BytesDeserialize,
    };
    use wasm_direct_dns::resolver::Resolver;
    use wasm_direct_http::{
        HttpHandle, HttpRoutePattern, HttpServer, StaticHttpRouter,
    };
    use wasm_direct_tls::trust::Trust;

    use crate::args::Args;

    #[cfg(unix)]
    use super::consts::EXECUTABLE_MODE;
    use super::{
        Row, Update,
        consts::{ARCH, HOST, KIND, PLATFORM},
    };

    /// The paths of the controller of the cases.
    fn args() -> Args {
        Args {
            settings: PathBuf::try_from("/settings.json").unwrap(),
            logs: PathBuf::try_from("/logs").unwrap(),
        }
    }

    /// A manifest whose rows name a later platform, leave out the
    /// architecture or carry a field of another type reads whole, each
    /// absent field empty.
    #[test]
    fn rows_of_later_releases() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let manifest = br#"[
                {"kind":"wasm-direct-controller","platform":"riscv","arch":"riscv64","version":1},
                {"kind":"winget","sha256":"00"}
            ]"#;
            let rows: Vec<Row> = manifest.parse_json_bytes().await.unwrap();
            let kinds = rows.iter().map(|row| (&*row.platform, &*row.arch));
            let kinds: Vec<_> = kinds.collect();
            assert_eq!(kinds, [("riscv", "riscv64"), ("", "")]);
        })
    }

    /// The release of the controller: the manifest at `get.mobilex.kr` holds
    /// one row of the controller for the platform and the architecture of
    /// the machine, its URL under `get.mobilex.kr` naming its kind and its
    /// SHA-256 of 64 lowercase hex digits, and a controller whose own SHA-256
    /// is that of the row finds no release to follow. The release of the row
    /// lands twice in the temporary directory of the process, the second
    /// read in place of the first, under the SHA-256 of the row and, on
    /// Linux and macOS, with the rights to run. The case prints the SHA-256
    /// of its own executable on the standard output through one eDMA write,
    /// so a run checks it against the file it ran.
    #[test]
    fn release_of_the_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let own = Update::own().await.unwrap();
            println!("OWN {own}");
            assert_eq!(own.len(), 64);
            let resolver = Resolver::open().await.unwrap();
            let trust = Trust::open().await.unwrap();
            let row = Update::follower(&resolver, &trust, &own).await;
            let row = row.unwrap().unwrap();
            assert_eq!((&*row.platform, &*row.arch), (PLATFORM, ARCH));
            let lower = |digit: u8| matches!(digit, b'0'..=b'9' | b'a'..=b'f');
            assert!(row.sha256.len() == 64 && row.sha256.bytes().all(lower));
            let downloads = format!("https://{HOST}/downloads/{KIND}-");
            assert!(row.url.starts_with(&downloads), "{}", row.url);
            assert!(row.url.contains(&*row.sha256), "{}", row.url);
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            let first = update.download(&resolver, &trust, &row).await.unwrap();
            let path = update.download(&resolver, &trust, &row).await.unwrap();
            assert_eq!(&*first, &*path);
            println!("RELEASE {path:?}");
            let bytes = fs::read(&path).await.unwrap();
            assert_eq!(Update::hex(&bytes), row.sha256);
            cfg_select! {
                unix => {
                    let metadata = builtins::fs::statx(&path).await.unwrap();
                    let mode = u32::from(EXECUTABLE_MODE);
                    assert_eq!(metadata.mode & mode, mode);
                }
                _ => {}
            }
            builtins::fs::unlink(&path).await.unwrap();
            update.queue.rx.close().await.unwrap();
            update.queue.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
            let row = Update::follower(&resolver, &trust, &row.sha256).await;
            assert!(row.unwrap().is_none());
        })
    }

    /// The update owner with a period of one hour starts the read of the
    /// release at its start and ends at once at its stop beside that read,
    /// leaving zero files in its temporary directory; the release that
    /// follows takes the paths of the controller and the switches of its
    /// command line, without its switch the owner stays closed, and a
    /// period of zero seconds answers the error of Clap.
    #[test]
    fn stop_ends_the_update_owner() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Update::switch(Command::new("controller"));
            let zero = ["controller", "--update", "--update-period", "0"];
            assert!(command.clone().try_get_matches_from(zero).is_err());
            let given = ["controller", "--update", "--update-period", "3600"];
            let switches = command.clone().try_get_matches_from(given);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            assert_eq!(update.period.as_secs(), 3600);
            let arguments = [
                "--settings",
                "/settings.json",
                "--logs",
                "/logs",
                "--update",
                "--update-period",
                "3600",
            ];
            assert_eq!(update.arguments, arguments);
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let stop = update.stop();
            let (ended, stopped) =
                join(update.run(root.tx.detach()), stop).await;
            ended.unwrap();
            stopped.unwrap();
            let switches = command.try_get_matches_from(["controller"]);
            let closed =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            assert!(closed.unwrap().is_none());
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    /// A release that ended before its handover answers the wait of its end
    /// once it ends, then leaves its handle and
    /// keeps the controller on its own release with zero files written: the
    /// case starts its own executable, which lists its cases and ends, as
    /// the release that follows the manifest names.
    #[test]
    fn release_that_ended_before_its_handover() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let own = Update::own().await.unwrap();
            let resolver = Resolver::open().await.unwrap();
            let trust = Trust::open().await.unwrap();
            let row = Update::follower(&resolver, &trust, &own).await;
            let row = row.unwrap().unwrap();
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            let program = Update::executable().unwrap();
            let id = process::spawn(
                &program,
                &["--list"],
                &update.directory,
                "",
                "",
            );
            let mut successor = (Some(id.await.unwrap()), row.sha256.clone());
            cfg_select! {
                target_os = "windows" => {}
                _ => Update::end(successor.0).await.unwrap(),
            }
            while successor.0.is_some() {
                let release = update.release(&trust, &own, &mut successor);
                assert!(release.await.unwrap().is_none());
                time::sleep(Duration::from_millis(10)).await.unwrap();
            }
            assert_eq!(successor.1, row.sha256);
            let path = update.directory.join(&format!("{KIND}-{}", row.sha256));
            assert!(builtins::fs::statx(&path).await.is_err());
            update.queue.rx.close().await.unwrap();
            update.queue.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    /// A controller that starts while another serves at its address hands
    /// that one the stop over the connection it made ahead of its own bind:
    /// the listening socket of the case stands beside that of the
    /// controller before it at the same address on Linux, macOS and
    /// Windows, and the stop answers 200 and reaches the controller before
    /// it.
    #[test]
    fn stop_reaches_the_controller_before() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_325));
        runtime.block_on(async {
            let stops = pipe::pipe2::<()>(1).await.unwrap();
            let stop = stops.tx.detach();
            let router = StaticHttpRouter::<&str>::default();
            let mut before = HttpServer::bind_with_router(address, 8, router)
                .await
                .unwrap();
            let route = HttpRoutePattern::from_static("^/v1/stop$");
            before.register("^/v1/stop$", route, move || {
                Some(move |handle: HttpHandle| async move {
                    let response = handle.response(200).await?.send().await?;
                    stop.send(()).await?;
                    Ok(response)
                })
            });
            let predecessor = builtins::socket::connect_tcp(address).await;
            let predecessor = predecessor.unwrap();
            let router = StaticHttpRouter::<&str>::default();
            let beside = HttpServer::bind_with_router(address, 8, router).await;
            let served = async move {
                let fd = before.accept().await?.unwrap();
                before.handle_raw_once(fd.as_raw_fd()).await;
                fd.close().await?;
                before.close().await
            };
            let (served, handed) =
                join(served, Update::hand_over(predecessor)).await;
            served.unwrap();
            handed.unwrap();
            stops.rx.next().await.unwrap();
            beside.unwrap().close().await.unwrap();
            stops.rx.close().await.unwrap();
            stops.tx.close().await.unwrap();
        })
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// The open of the update owner under a service unit that names
    /// `PIDFile=` writes the process ID of the controller into that file,
    /// the number `/proc/thread-self` names ahead of its thread, in place of
    /// a longer number the file held.
    #[cfg(target_os = "linux")]
    #[test]
    fn process_named_for_the_service_unit() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let switches = |arguments: &[&str]| {
                let command = Update::switch(Command::new("controller"));
                command.try_get_matches_from(arguments).unwrap()
            };
            let plain = switches(&["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update = Update::open(&args(), &plain, log.tx.detach())
                .await
                .unwrap()
                .unwrap();
            let path = update.directory.join(&format!("{KIND}.pid"));
            let file = fs::File::create(&path, false).await.unwrap();
            file.write_all(b"4194304123").await.unwrap();
            file.close().await.unwrap();
            let name: &str = &path;
            let named = ["controller", "--update", "--update-pid-file", name];
            Update::open(&args(), &switches(&named), log.tx.detach())
                .await
                .unwrap();
            let id = fs::read(&path).await.unwrap();
            let thread = PathBuf::try_from("/proc/thread-self").unwrap();
            let thread = builtins::fs::read_link(&thread).await.unwrap();
            let id = core::str::from_utf8(&id).unwrap();
            println!("PID {id} THREAD {thread:?}");
            assert!(thread.starts_with(&format!("{id}/")), "{id}");
            builtins::fs::unlink(&path).await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
