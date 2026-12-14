//! The automatic update of the controller.

mod consts;

#[cfg(target_os = "windows")]
use alloc::boxed::Box;
use alloc::{format, rc::Rc, string::String, vec, vec::Vec};
#[cfg(target_os = "windows")]
use core::{future, pin::Pin};
use core::{
    cell::Cell,
    net::{SocketAddr, SocketAddrV4},
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use serde::Deserialize;
#[cfg(unix)]
use wasm_direct_core::error::Error;
#[cfg(test)]
use wasm_direct_core::fs;
use wasm_direct_core::future::spawn_local;
use wasm_direct_core::{
    builtins::{self, pipe, process, socket, time},
    clap::{
        Arg, ArgAction, ArgMatches, Command, Id, parser::ValueSource,
        value_parser,
    },
    digest::{Context, SHA256},
    error::ErrorKind,
    fd::{AsRawFd, OwnedFd, RawFd},
    fs::{File, FileOptions, FileType},
    futures::{
        TryStreamExt,
        future::{Either, join, select},
    },
    path::{Path, PathBuf},
    pipe::{TypedPipe2, TypedTx},
    primitive::U64Primitive,
    result::Result,
    serde::BytesDeserialize,
};
use wasm_direct_dns::resolver::Resolver;
#[cfg(target_os = "linux")]
use wasm_direct_host::mounts::Mounts;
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
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::os::system_program;
#[cfg(target_os = "windows")]
use crate::os::windows::{
    current_application_id, current_package_path, system_program,
    windows_program,
};
#[cfg(all(feature = "engine", target_os = "windows"))]
use crate::resident::Resident;

#[cfg(all(feature = "tray", target_os = "windows"))]
use self::consts::ASSETS;
#[cfg(all(feature = "engine", target_os = "windows"))]
use self::consts::{HANDLE_FLAGS, LIBRARY, LOADED_FLAGS, RESIDENT, WHOLE};
#[cfg(unix)]
use self::consts::EXECUTABLE_MODE;
#[cfg(not(target_os = "linux"))]
use self::consts::NAME;
#[cfg(target_os = "macos")]
use self::consts::{
    APP_INSTALL_TIMEOUT, APP_INSTALLER, APP_PACKAGE, CONTROLLERS, KILLED,
    NOTIFIED, PKILL, UNMATCHED,
};
use self::consts::{
    ARCH, CLOSED, CONTROLLER, DIGEST_PART, DIRECTORY_ENV,
    DIRECTORY_ID, DISABLE_ID, END, ENV, FETCHED,
    GET, HOST, ID, KIND, LOCATION, LOGS_ID, LONG, MANIFEST, NO_CONTENT, OK, PERIOD,
    PERIOD_ENV, PERIOD_ID, PLATFORM, PORT, QUEUE, READ_STEP, RELEASE, RETRY,
    RUNNING, SCHEME, SETTINGS_ID, STOP, TEMPORARY_REDIRECT, WATCH,
};
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
use self::consts::{ASUSER, HAND, LAUNCHCTL, SESSION, TRAY, TRUE};
#[cfg(target_os = "linux")]
use self::consts::{
    CHILDREN, CREDENTIALS_ENV, CREDENTIALS_ID, DOWNLOADS, EXECUTABLE, FIELDS,
    INSTALLERS, KILL, KILLED, LINK, MAIN, MANAGERS, NOTIFIED, NOTIFY,
    NOTIFY_ENV, NOTIFY_ID, OS_RELEASE, OS_RELEASE_CREDENTIAL, OS_RELEASE_ENV,
    OS_RELEASE_ID, PAGE, PID_ENV, PID_ID, PROCESS, QUOTES, ROLLING, RUNNER,
    STAT, TASKS, TRANSIENT,
};
#[cfg(target_os = "windows")]
use self::consts::{
    CONTROLLERS, ENDING, OTHER, PAGE, RESTART, RESTART_FILE, RUN,
    SCHTASKS, SEPARATOR, STARTED, TASKKILL,
};
#[cfg(any(target_os = "windows", test))]
use self::consts::RESTART_DEFINITION;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use self::consts::DEPLOYS;
#[cfg(all(feature = "vpn", target_os = "windows"))]
use {crate::os::windows::GetCurrentProcessId, self::consts::PROCESS};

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

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct Row {
    arch: String,
    kind: String,
    platform: String,
    sha256: String,
    url: String,
    #[cfg(target_os = "macos")]
    #[serde(rename = "controllerSha256")]
    controller_sha256: String,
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
/// Whether the stop at `/v1/stop` hands this controller over to its
/// successor, which holds the update owner from ending that successor
/// while it takes the device and the pairs of this one.
static HANDING: AtomicBool = AtomicBool::new(false);

// 교시: "결함은 늘 우리 코드 탓" Each read of `bounded` past `FETCHED` ran on
// in its task while the owner started the next read 60 s later, so the
// reads of DataPond-ARM under TCG stood one beside another on the thread of
// the owner (2026-12-11 09:21 to 09:53 KST: "failed to take the release
// that follows the controller: timed out" six times, the main thread of the
// controller at 2132 s of CPU in 43 minutes, six TLS connections to the
// address of the relay and the releases, and every request through the
// relay took 6 to 48 s against 0.5 s locally).
/// Whether a read of `bounded` owns a socket or is connecting. The next
/// read starts after the current exchange has drained its I/O.
static READING: AtomicBool = AtomicBool::new(false);

/// The hold of `READING` by the read in flight, which gives it back at the
/// end of that read or once its task drops.
struct Reading;

impl Drop for Reading {
    fn drop(&mut self) {
        READING.store(false, Ordering::Release);
    }
}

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
/// It asks the name servers of the machine through `Resolver` and anchors
/// the TLS connection in the certificate authorities of the machine through
/// `Trust`, both read again in each period. The switch `--update` turns it on,
/// `--update-period` names the seconds of its period, 1800 by default, and
/// `--update-directory` its temporary directory, that of the process by
/// default; between two reads it waits on the eDMA sleep of wasm-direct-core
/// beside the eDMA recv of its pipe, so the scheduler gives it zero CPU, and
/// its stop on that pipe ends it.
pub struct Update {
    arguments: Vec<String>,
    directory: PathBuf,
    log: TypedTx<String, RawFd>,
    #[cfg(target_os = "linux")]
    notify: bool,
    #[cfg(target_os = "linux")]
    os_release_file: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    os_release_credential: Option<PathBuf>,
    #[cfg(target_os = "windows")]
    handing: Option<Pin<Box<dyn future::Future<Output = Result<Vec<u8>>>>>>,
    /// The handover of the VPN owner of the controller before this one, as
    /// the answer of its stop carried it, for the VPN owner of this one.
    #[cfg(target_os = "windows")]
    handover: Option<Vec<u8>>,
    period: Duration,
    predecessor: Option<OwnedFd>,
    queue: TypedPipe2<Option<()>>,
}

impl Update {
    /// Marks the handover of this controller to its successor begun, or
    /// ended short of its answer under `false`.
    pub fn handing(handing: bool) {
        HANDING.store(handing, Ordering::Release);
    }

    /// Adds `--update` and the explicit override `--no-update`, its period
    /// `--update-period` of at least one second and its temporary directory
    /// `--update-directory`, each also taken from its environment value
    /// (`WASM_DIRECT_CONTROLLER_UPDATE`,
    /// `WASM_DIRECT_CONTROLLER_UPDATE_PERIOD`, and `TMPDIR` on Linux and
    /// macOS or `TEMP` on Windows), and on Linux the PID file of its service
    /// unit `--update-pid-file`, taken from the `PIDFILE` systemd hands it,
    /// and the socket of the messages to systemd `--update-notify-socket`,
    /// taken from its `NOTIFY_SOCKET`, to the Clap command. Linux services
    /// can also supply their OS release file through
    /// `--update-os-release-file` or `WASM_DIRECT_CONTROLLER_OS_RELEASE_FILE`.
    /// Otherwise an `os-release` credential in `CREDENTIALS_DIRECTORY`
    /// takes precedence over the host's mounted or installed release file.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let disabled = Arg::new(DISABLE_ID)
            .long(DISABLE_ID)
            .action(ArgAction::SetTrue);
        let period = Arg::new(PERIOD_ID)
            .long(PERIOD_ID)
            .env(PERIOD_ENV)
            .value_parser(value_parser!(u64).range(1..))
            .default_value(PERIOD);
        let directory = Arg::new(DIRECTORY_ID)
            .long(DIRECTORY_ID)
            .env(DIRECTORY_ENV);
        let command =
            command.arg(switch).arg(disabled).arg(period).arg(directory);
        cfg_select! {
            target_os = "linux" => {
                let notify = Arg::new(NOTIFY_ID).long(NOTIFY_ID);
                let pid = Arg::new(PID_ID).long(PID_ID).env(PID_ENV);
                let os_release = Arg::new(OS_RELEASE_ID)
                    .long(OS_RELEASE_ID)
                    .env(OS_RELEASE_ENV);
                let credentials = Arg::new(CREDENTIALS_ID)
                    .long(CREDENTIALS_ID)
                    .env(CREDENTIALS_ENV);
                command
                    .arg(notify.env(NOTIFY_ENV))
                    .arg(pid)
                    .arg(os_release)
                    .arg(credentials)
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
        if switches.get_flag(DISABLE_ID) || !switches.get_flag(ID) {
            return Ok(None);
        }
        let arguments = cfg_select! {
            all(feature = "tray", target_os = "windows") => {
                Self::assets(Self::arguments(args, switches))?
            }
            _ => Self::arguments(args, switches),
        };
        let directory =
            switches.get_one::<String>(DIRECTORY_ID).map(String::as_str);
        #[cfg(target_os = "macos")]
        let darwin_directory = if directory.is_none() {
            crate::os::macos::temporary_directory()
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let directory = directory.or(darwin_directory.as_deref());
        #[cfg(windows)]
        let windows_directory = if directory.is_none() {
            Some(crate::os::windows::temporary_directory()?)
        } else {
            None
        };
        #[cfg(windows)]
        let directory = directory.or(windows_directory.as_deref());
        // On Linux startup has already opened the configured logs directory
        // and can use it for staging when the service supplies no TMPDIR.
        #[cfg(target_os = "linux")]
        let directory = directory.or(Some(&*args.logs));
        let directory = directory.ok_or(ErrorKind::NotFound)?;
        let directory = PathBuf::try_from(directory)?;
        #[cfg(target_os = "linux")]
        let (os_release_file, os_release_credential) = {
            let absolute = |id| {
                switches
                    .get_one::<String>(id)
                    .map(|path| {
                        if !path.starts_with('/') {
                            return Err(ErrorKind::InvalidInput.into());
                        }
                        PathBuf::try_from(path.as_str())
                    })
                    .transpose()
            };
            let file = absolute(OS_RELEASE_ID)?;
            let credential = if file.is_some() {
                None
            } else {
                absolute(CREDENTIALS_ID)?
                    .map(|dir| dir.join(OS_RELEASE_CREDENTIAL))
            };
            (file, credential)
        };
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
            #[cfg(target_os = "windows")]
            handing: None,
            #[cfg(target_os = "windows")]
            handover: None,
            log,
            #[cfg(target_os = "linux")]
            notify: switches.get_one::<String>(NOTIFY_ID).is_some(),
            #[cfg(target_os = "linux")]
            os_release_file,
            #[cfg(target_os = "linux")]
            os_release_credential,
            period,
            predecessor: None,
            queue,
        }))
    }

    #[cfg(target_os = "linux")]
    async fn read_os_release(&self) -> Result<Vec<u8>> {
        if let Some(path) = &self.os_release_file {
            return wasm_direct_core::fs::read(path).await;
        }
        if let Some(path) = &self.os_release_credential {
            match wasm_direct_core::fs::read(path).await {
                Err(error) if *error.kind() == ErrorKind::NotFound => {}
                result => return result,
            }
        }
        Mounts::read_host_system_file(&OS_RELEASE).await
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

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다."
    /// Hands the stop to the controller before this one over the connection
    /// of `precede`, when it stands, and waits through `hand_over` for the
    /// end of that controller, which frees the one adapter of the network of
    /// the account that Windows admits per machine for the open of this
    /// controller; at `END` that controller ends through `close` and the wait
    /// goes on to its end, a fault or that end writes one warning line, and
    /// a `taskkill` that fails leaves the rest of that wait (`handing`) to
    /// `run`. Once that controller ended, `deployed` starts the
    /// deployment of the package of this release, and a fault of it writes
    /// one warning line while this controller keeps serving.
    #[cfg(target_os = "windows")]
    pub async fn succeed(mut self) -> Self {
        self.succeeded().await;
        self
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// Takes the handover of the VPN owner of the controller before this one
    /// that `succeed` read from the answer of its stop, when it carried one.
    #[cfg(target_os = "windows")]
    pub fn handover(&mut self) -> Option<Vec<u8>> {
        self.handover.take()
    }

    /// The work of `succeed`.
    #[cfg(target_os = "windows")]
    async fn succeeded(&mut self) {
        // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
        // 컨트롤러를 무중단 배포하라."
        // A release started from its temporary directory whose controller
        // before it refuses the connection of `precede` ends that controller
        // through `close` and deploys the package of its release, the way a
        // controller that answers no stop within `END` does (DataPond-ARM
        // 632 and 633: the controller before refused 17832, so the release
        // that followed stood beside it with neither stop nor deployment).
        if self.predecessor.is_none() {
            if matches!(Self::package_directory(), Ok(None))
                && let Some(line) = self.ended_past().await
            {
                let _ = self.log.send(line).await;
            }
            return;
        }
        if let Some(predecessor) = self.predecessor.take() {
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
            // 끊기지 않게 하는 것을 포함한다."
            // An answer that carries the handover of the VPN owner returns at
            // once, so the VPN owner of this controller carries the network
            // on while the controller before ends; `run` waits for that end
            // (`handing`) and then deploys.
            let stopped = pin!(Self::asked(predecessor));
            let bound = pin!(time::sleep(END));
            let predecessor = match select(stopped, bound).await {
                Either::Left((Ok((handover, client)), _)) => {
                    if !handover.is_empty() {
                        self.handover = Some(handover);
                        self.handing = Some(Box::pin(Self::ended(client)));
                        return;
                    }
                    client
                }
                // A controller before this one that ends or breaks the
                // connection ahead of its answer (a crash at its stop among
                // them) ends through `close` and the deployment follows, so
                // the handover ends past it.
                Either::Left((Err(error), _)) => {
                    let line = format!(
                        "failed to stop the controller before this one: \
                         {error}"
                    );
                    let _ = self.log.send(line).await;
                    if let Some(line) = self.ended_past().await {
                        let _ = self.log.send(line).await;
                    }
                    return;
                }
                // A controller that answers no stop ends through `close`, and
                // the deployment of the package of this release follows, so
                // the machine comes to the package of this release past it.
                Either::Right(_) => {
                    let line = "the controller before this one answered no \
                                stop within its bound";
                    let _ = self.log.send(String::from(line)).await;
                    let line = match self.close().await {
                        Ok(0) => self.deployed().await,
                        Ok(status) => Some(format!(
                            "the end of the controller before this one ends \
                             in {status}"
                        )),
                        Err(error) => Some(format!(
                            "failed to end the controller before this one: \
                             {error}"
                        )),
                    };
                    if let Some(line) = line {
                        let _ = self.log.send(line).await;
                    }
                    return;
                }
            };
            let mut handed = Box::pin(Self::ended(predecessor));
            let ended = pin!(time::sleep(END));
            let line = match select(handed.as_mut(), ended).await {
                Either::Left((Ok(_), _)) => self.deployed().await,
                Either::Left((Err(error), _)) => Some(format!(
                    "failed to stop the controller before this one: {error}"
                )),
                Either::Right(_) => match self.close().await {
                    Ok(0) => {
                        let _ = handed.await;
                        let line = self.deployed().await;
                        line.or(Some(String::from(
                            "the controller before this one ended past its \
                             stop",
                        )))
                    }
                    _ => {
                        self.handing = Some(handed);
                        Some(String::from(
                            "the controller before this one stands past its \
                             stop",
                        ))
                    }
                },
            };
            if let Some(line) = line {
                let _ = self.log.send(line).await;
            }
        }
    }

    /// Ends the controllers before this one through `close` and then starts
    /// `deployed`, for a controller before this one that answered no stop,
    /// and answers the warning line of either.
    #[cfg(target_os = "windows")]
    async fn ended_past(&self) -> Option<String> {
        match self.close().await {
            Ok(0) => self.deployed().await,
            Ok(status) => Some(format!(
                "the end of the controllers before this one ends in {status}"
            )),
            Err(error) => Some(format!(
                "failed to end the controllers before this one: {error}"
            )),
        }
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Ends every controller of this machine whose image stands apart from
    /// the image of this one through the `taskkill` of Windows, started by
    /// the eDMA process start of wasm-direct-core in the temporary
    /// directory, and answers the status of `taskkill`: the controller
    /// before this one that stands past its stop ends so, and the adapter of
    /// the network of the account it holds comes free for the open of this
    /// controller. The processes that controller started keep running, as
    /// this controller stands among them when that controller started it
    /// from its temporary directory.
    #[cfg(target_os = "windows")]
    async fn close(&self) -> Result<i32> {
        let path = Self::image()?;
        let mut image = path.as_bytes().rsplit(|byte| *byte == SEPARATOR);
        let image = core::str::from_utf8(image.next().unwrap_or_default())?;
        let [force, filter] = ENDING;
        let other = format!("{OTHER}{image}");
        let ending = [force, filter, CONTROLLERS, filter, &other];
        let directory = &self.directory;
        let program = system_program(TASKKILL)?;
        let id = process::spawn(&program, &ending, directory, CLOSED, CLOSED);
        let id = id.await?;
        let waited = process::wait(id, STARTED).await;
        process::release(id).await?;
        waited
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라."
    /// Starts the deployment of the package of this release through
    /// `deploy` and answers its warning line: none for a status of 0, else
    /// the status of `schtasks` on Windows or of `systemd-run` on Linux, or
    /// the fault of its start.
    // 교시: "결함은 늘 우리 코드 탓" A read of the installers table or the
    // package that timed out tries again `RETRY` apart, up to `DEPLOYS`, so
    // a release of the temporary directory still deploys its package.
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    async fn deployed(&self) -> Option<String> {
        let mut tries = DEPLOYS;
        loop {
            match self.deploy().await {
                Ok(0) => return None,
                Ok(status) => {
                    return Some(format!(
                        "the deployment of the package of the controller \
                         ends in {status}"
                    ));
                }
                Err(error)
                    if tries > 1 && *error.kind() == ErrorKind::TimedOut =>
                {
                    tries -= 1;
                    let line = format!(
                        "failed to deploy the package of the controller: \
                         {error}; it tries again"
                    );
                    let _ = self.log.send(line).await;
                    if let Err(error) = time::sleep(RETRY).await {
                        return Some(format!(
                            "failed to deploy the package of the controller: \
                             {error}"
                        ));
                    }
                }
                Err(error) => {
                    return Some(format!(
                        "failed to deploy the package of the controller: \
                         {error}"
                    ));
                }
            }
        }
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라." The package manager deploys a package without a
    // signature that holds Executable activations for an elevated caller
    // alone (DataPond-ARM, release 445, events 796 and 401), so a controller
    // run from its temporary directory leaves the deployment of the package
    // of its release to the task the installer registers at its elevated
    // install.
    /// Starts the task `RUN` names through the `schtasks` of Windows,
    /// started by the eDMA process start of wasm-direct-core in the
    /// temporary directory, when the executable of this controller stands
    /// apart from the packaged one, and answers the status of `schtasks`:
    /// the installer that task keeps deploys the package of the release the
    /// manifest names, whose application then hands this controller the
    /// stop; a packaged controller starts none and answers 0.
    #[cfg(target_os = "windows")]
    async fn deploy(&self) -> Result<i32> {
        if Self::package_directory()?.is_some() {
            return Ok(0);
        }
        let directory = &self.directory;
        let program = system_program(SCHTASKS)?;
        let id = process::spawn(&program, &RUN, directory, CLOSED, CLOSED);
        let id = id.await?;
        let waited = process::wait(id, STARTED).await;
        process::release(id).await?;
        waited
    }

    // 교시: "결함은 늘 우리 코드 탓" The packaged controller of DataPond-ARM
    // ended at 2026-12-11 01:20:01 KST (0xc0000409 in ntdll, 635) and no
    // controller ran again: the start task of the package runs at the logon
    // alone and the updater lives in the controller that ended, so the
    // machine stood without a controller and every pair of it dropped.
    /// Registers the task of `RESTART` through `registered` and hands a
    /// status past 0 or a fault of it as one warning line to `log`.
    #[cfg(target_os = "windows")]
    async fn restart(
        directory: PathBuf,
        log: TypedTx<String, RawFd>,
    ) -> Result<()> {
        let line = match Self::registered(&directory).await {
            Ok(0) => return Ok(()),
            Ok(status) => {
                format!("the registration of the restart task ends in {status}")
            }
            Err(error) => {
                format!("failed to register the restart task: {error}")
            }
        };
        log.send(line).await
    }

    /// Registers, for a packaged controller, the task of `RESTART` through
    /// the `schtasks` of Windows started by the eDMA process start of
    /// wasm-direct-core in the temporary directory `directory`, whose crash
    /// event starts the application of the package again through the
    /// shell, and answers the status of `schtasks`; an unpackaged controller
    /// registers none and answers 0.
    #[cfg(target_os = "windows")]
    async fn registered(directory: &PathBuf) -> Result<i32> {
        let Some((_, image)) = Self::packaged_image()? else {
            return Ok(0);
        };
        let application =
            current_application_id()?.ok_or(ErrorKind::NotFound)?;
        let explorer = windows_program("explorer.exe")?;
        let definition =
            Self::restart_definition(&application, &explorer, &image);
        let program = system_program(SCHTASKS)?;
        let bytes = definition.encode_utf16().flat_map(u16::to_le_bytes);
        let bytes: Vec<u8> = bytes.collect();
        let path = directory.join(RESTART_FILE);
        let options = FileOptions::default().create().truncate();
        let options = options.no_follow().write_only();
        let file = File::open(&path, options).await?;
        let written = file.write_all(&bytes).await;
        let closed = file.close().await;
        if written? != bytes.len().to_u64() {
            return Err(ErrorKind::WriteZero.into());
        }
        closed?;
        let file = core::str::from_utf8(path.as_bytes())?;
        let [create, force, name, task, xml] = RESTART;
        let arguments = [create, force, name, task, xml, file];
        let id =
            process::spawn(&program, &arguments, directory, CLOSED, CLOSED);
        let id = id.await?;
        let waited = process::wait(id, STARTED).await;
        process::release(id).await?;
        let unlinked = builtins::fs::unlink(&path).await;
        let status = waited?;
        unlinked.map(|()| status)
    }

    /// Returns the AppModel package directory when it contains this image.
    #[cfg(target_os = "windows")]
    fn package_directory() -> Result<Option<String>> {
        Ok(Self::packaged_image()?.map(|(directory, _)| directory))
    }

    #[cfg(target_os = "windows")]
    fn packaged_image() -> Result<Option<(String, String)>> {
        let image = Self::image()?;
        let Some(package) = current_package_path()? else {
            return Ok(None);
        };
        let image = core::str::from_utf8(image.as_bytes())?;
        let name = Self::windows_package_image_name(image, &package);
        Ok(name.map(|name| (package, String::from(name))))
    }

    /// An unpacked update launched by the controller can inherit its
    /// package identity. The registered image resides in the package root.
    #[cfg(any(target_os = "windows", test))]
    fn windows_package_image_name<'a>(
        image: &'a str,
        package: &str,
    ) -> Option<&'a str> {
        let (directory, name) = image.rsplit_once('\\')?;
        (!name.is_empty()
            && directory.eq_ignore_ascii_case(package.trim_end_matches('\\')))
        .then_some(name)
    }

    /// The restart task activates the package's full controller application.
    #[cfg(any(target_os = "windows", test))]
    fn restart_definition(
        application: &str,
        explorer: &str,
        image: &str,
    ) -> String {
        fn xml_text(text: &str) -> String {
            text.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
        }

        let [query, command, arguments, end] = RESTART_DEFINITION;
        // Windows file names may contain apostrophes and exclude double quotes.
        let quote = if image.contains('\'') { '"' } else { '\'' };
        let image = format!("{quote}{image}{quote}");
        [
            query,
            &xml_text(&xml_text(&image)),
            command,
            &xml_text(explorer),
            arguments,
            &xml_text(application),
            end,
        ]
        .concat()
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라." and "설치는 winget, deb, yum 등 패키징 방식만
    // 허용한다. 예외는 없다." The own update hands over the binary alone, so
    // a machine installed before a file of the package (the session bus
    // policy of the tray, release 442) holds that file on no later release
    // (data-pond-ubuntu aarch64 on 390, rebuild-o20-716c.out).
    /// Deploys the package of this release on Linux, the form of `deploy`
    /// on Windows: the row of `INSTALLERS` for the platform and the
    /// architecture of the machine whose distribution is the first of the
    /// `ID` and `ID_LIKE` of os-release(5) with a row of its `VERSION_ID`
    /// (`ROLLING` when it names none) and a format with an installed package
    /// manager; its bytes through `download`; and its package manager
    /// started by `RUNNER` in a transient unit of the system manager by the
    /// eDMA process start of wasm-direct-core, outside the unit of this
    /// controller, so a package script that stops or starts that unit
    /// leaves the deployment running. It answers the status of `RUNNER`,
    /// and a distribution with no row answers `NotFound`.
    #[cfg(target_os = "linux")]
    async fn deploy(&self) -> Result<i32> {
        let release = self.read_os_release().await?;
        let release = core::str::from_utf8(&release)?;
        let [id, like, version] = FIELDS.map(|key| Self::field(release, key));
        let version = version.unwrap_or(ROLLING);
        let like = like.into_iter().flat_map(str::split_ascii_whitespace);
        let names = id.into_iter().chain(like);
        let (resolver, trust) = Self::network().await?;
        let response =
            Self::follow(&resolver, &trust, HOST, INSTALLERS).await?;
        if response.status != OK {
            return Err(ErrorKind::InvalidData.into());
        }
        let rows = core::str::from_utf8(&response.body)?.lines();
        let rows: Vec<Vec<&str>> =
            rows.map(|row| row.split('\t').collect()).collect();
        let candidates = names.flat_map(|name| {
            rows.iter().filter_map(move |row| match row[..] {
                [platform, distribution, number, arch, format, sha256, file]
                    if (platform, distribution, number, arch)
                        == (PLATFORM, name, version, ARCH) =>
                {
                    Some((format, sha256, file))
                }
                _ => None,
            })
        });
        let mut selected = None;
        'candidate: for (format, sha256, file) in candidates {
            let Some((_, names, arguments)) =
                MANAGERS.iter().find(|manager| manager.0 == format)
            else {
                continue;
            };
            for &name in *names {
                match system_program(name).await {
                    Ok(manager) => {
                        selected = Some((manager, *arguments, sha256, file));
                        break 'candidate;
                    }
                    Err(error) if *error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        let (manager, arguments, sha256, file) =
            selected.ok_or(ErrorKind::NotFound)?;
        let runner = system_program(RUNNER).await?;
        let row = Row {
            sha256: String::from(sha256),
            url: format!("{SCHEME}{HOST}{DOWNLOADS}{file}"),
            ..Row::default()
        };
        let path = self.download(&resolver, &trust, &row, file).await?;
        let mut line = Vec::from(TRANSIENT);
        line.push(&*manager);
        line.extend_from_slice(arguments);
        line.push(&**path);
        let directory = &self.directory;
        let id = process::spawn(&runner, &line, directory, CLOSED, CLOSED);
        let id = id.await?;
        let waited = process::wait(id, NOTIFIED).await;
        process::release(id).await?;
        waited
    }

    /// Whether this controller runs from the temporary directory
    /// `directory`, a release a controller before it started, in place of
    /// the executable of its package. The procfs executable link names it.
    // 교시: "결함은 늘 우리 코드 탓" `executable` answers the link
    // `/proc/self/exe` itself on Linux, which stands inside no temporary
    // directory, so no release of 641 or 642 deployed its package
    // (data-pond-ubuntu arm64 ran the executable of 642 from /tmp at
    // 2026-12-11 08:32 KST beside the package of 640).
    #[cfg(target_os = "linux")]
    async fn temporary(directory: &PathBuf) -> bool {
        let Ok(executable) = Self::executable().await else {
            return false;
        };
        builtins::fs::read_link(&executable).await.is_ok_and(|executable| {
            Self::within(executable.as_bytes(), directory.as_bytes())
        })
    }

    /// Whether the path `path` stands inside the directory `directory`.
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn within(path: &[u8], directory: &[u8]) -> bool {
        let directory = directory.strip_suffix(b"/").unwrap_or(directory);
        path.strip_prefix(directory)
            .is_some_and(|rest| rest.first() == Some(&b'/'))
    }

    /// The value of the field `key` of the os-release(5) text `release`,
    /// its quotes left out, or `None` when it has no value.
    #[cfg(target_os = "linux")]
    fn field<'a>(release: &'a str, key: &str) -> Option<&'a str> {
        let value = release
            .lines()
            .rev()
            .find_map(|line| line.strip_prefix(key))?
            .trim_matches(QUOTES);
        (!value.is_empty()).then_some(value)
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
        // The registration of the restart task runs beside the owner, so the
        // more than 30 s of `schtasks` in DataPond-ARM holds no handover.
        #[cfg(target_os = "windows")]
        spawn_local(Self::restart(self.directory.clone(), self.log.detach()));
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
    /// when it stands, beside the eDMA recv of its pipe within `END`, so a
    /// controller before this one that takes the connection and answers
    /// nothing writes one warning line at `END` and a stop beside that wait
    /// ends the owner at once, and its session to this release (`console`),
    /// then reads the SHA-256 of its own executable once, then in each period
    /// clears the releases before its own and takes and starts the release
    /// that follows from the manifest and waits out the period beside the eDMA
    /// recv of its pipe and the end of that release, until its stop; a stop of
    /// the controller before this one, a read, a write or a start of the
    /// release that fails writes one warning line and leaves the controller on
    /// its release until the next period, and a stop beside that read ends it
    /// at once, its dropped eDMA works aborted. On Linux a stop with a
    /// started release under a unit that names `NOTIFY_SOCKET` names that
    /// release the main process of the unit first (`main`), and a fault of
    /// it writes one warning line. On Linux and macOS, `END` after that stop
    /// or after the start without the connection of `precede` (on Linux the
    /// owner of the drives takes that connection), the controllers before
    /// this one that still stand end through `close` (on macOS every other
    /// controller apart from the ones this one descends from), and a fault of
    /// it writes one warning line. On Windows the rest of the
    /// wait for the end of the controller before this one that `succeed`
    /// left (`handing`) goes first beside the eDMA recv of its pipe, and that
    /// end starts `deployed`, whose warning line it writes.
    async fn serve(&mut self, predecessor: Option<OwnedFd>) -> Result<()> {
        let mut stopped = pin!(self.queue.rx.next());
        #[cfg(target_os = "linux")]
        let preceded = predecessor.is_some();
        if let Some(predecessor) = predecessor {
            // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
            // 컨트롤러를 무중단 배포하라."
            let handed = pin!(Self::hand_over(predecessor));
            let bound = pin!(time::sleep(END));
            let handed = select(select(handed, bound), stopped.as_mut());
            let handed = match handed.await {
                Either::Left((Either::Left((handed, _)), _)) => handed,
                Either::Left((Either::Right((bound, _)), _)) => {
                    bound.and(Err(ErrorKind::TimedOut.into()))
                }
                Either::Right((stopped, _)) => return stopped.map(drop),
            };
            match handed {
                Ok(_) => {
                    self.console().await;
                    cfg_select! {
                        target_os = "linux" => {
                            if let Some(line) = self.deployed().await {
                                let _ = self.log.send(line).await;
                            }
                        }
                        _ => {}
                    }
                }
                Err(error) => {
                    // The predecessor can disappear before the handover
                    // request is written, including after a daemon restart.
                    if cfg!(target_os = "macos")
                        && matches!(
                            *error.kind(),
                            ErrorKind::BrokenPipe | ErrorKind::ConnectionRefused
                        )
                    {
                        self.console().await;
                    }
                    let line = format!(
                        "failed to stop the controller before this one: {error}"
                    );
                    let _ = self.log.send(line).await;
                }
            }
        } else {
            self.console().await;
        }
        cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고,
                // 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                // 연결이 끊기지 않게 하는 것을 포함한다."
                let needs_grace = cfg_select! {
                    target_os = "linux" => !Self::parents()
                        .await
                        .is_ok_and(|parents| parents.is_empty()),
                    _ => true,
                };
                if needs_grace {
                    let ended = pin!(time::sleep(END));
                    match select(ended, stopped.as_mut()).await {
                        Either::Left((ended, _)) => {
                            ended?;
                            if let Err(error) = self.close().await {
                                let line = format!(
                                    "failed to end the controllers apart from \
                                     this one: {error}"
                                );
                                let _ = self.log.send(line).await;
                            }
                        }
                        Either::Right((stopped, _)) => {
                            return stopped.map(drop);
                        }
                    }
                }
            }
            _ => {}
        }
        // 교시: "결함은 늘 우리 코드 탓" On Linux the owner of the drives
        // takes the connection of `precede`, so a release a controller
        // started took no handover here and never deployed its package:
        // data-pond-ubuntu x64 held the package of 624 under the executable
        // of 639 and arm64 the one of 631 (2026-12-11 05:40 KST), and 640
        // deployed none either, as its parent had ended into the service
        // manager before it looked. A release that runs from the temporary
        // directory deploys its package `END` past its start.
        #[cfg(target_os = "linux")]
        if !preceded && Self::temporary(&self.directory).await {
            let ended = pin!(time::sleep(END));
            match select(ended, stopped.as_mut()).await {
                Either::Left((ended, _)) => {
                    ended?;
                    if let Some(line) = self.deployed().await {
                        let _ = self.log.send(line).await;
                    }
                }
                Either::Right((stopped, _)) => return stopped.map(drop),
            }
        }
        let own = Self::own().await?;
        let mut successor = (None, String::new());
        cfg_select! {
            target_os = "windows" => {
                if let Some(handing) = self.handing.take() {
                    // A controller that stands `END` past the answer of its
                    // stop ends through `close` (DataPond-ARM: the release
                    // before stood 20 min past it, its workspace owner past
                    // its stop, beside the package that took over).
                    let bound = pin!(time::sleep(END));
                    let handed = select(handing, bound);
                    let line = match select(handed, stopped.as_mut()).await {
                        // An engine takes over in the process of the
                        // resident, and the package stays as it stands.
                        // The end of the connection of a controller comes
                        // ahead of the end of its process, so one that stands
                        // `END` past it ends through `close` as well
                        // (DataPond-ARM, the Temp 8256 of 538: still, its
                        // connection ended, 10 min beside the package). The
                        // package alone does so: a release of the temporary
                        // directory starts the package that follows it
                        // within `END` (DataPond-VM, 21 s past the
                        // deployment), whose image its `close` names too,
                        // and the installer ends a package before it.
                        Either::Left((Either::Left((Ok(_), _)), _)) => cfg_select! {
                            feature = "engine" => {{
                                let ended = pin!(time::sleep(END));
                                match select(ended, stopped.as_mut()).await {
                                    Either::Left((ended, _)) => {
                                        ended?;
                                        match self.close().await {
                                            Ok(_) => None,
                                            Err(error) => Some(format!(
                                                "failed to end the \
                                                 controller before this \
                                                 one: {error}"
                                            )),
                                        }
                                    }
                                    Either::Right((stopped, _)) => {
                                        return stopped.map(drop);
                                    }
                                }
                            }}
                            _ => self.deployed().await,
                        },
                        Either::Left((Either::Left((Err(error), _)), _)) => {
                            Some(format!(
                                "failed to stop the controller before this \
                                 one: {error}"
                            ))
                        }
                        // The end through `close` deploys as the end of the
                        // handover does, so the machine comes to the package
                        // of this release past it (DataPond-ARM, 536 at
                        // 12:28:12Z: the task stood unstarted since 10:07Z).
                        Either::Left((Either::Right(_), _)) => {
                            match self.close().await {
                                Ok(0) => {
                                    let line = cfg_select! {
                                        feature = "engine" => None,
                                        _ => self.deployed().await,
                                    };
                                    line.or(Some(String::from(
                                        "the controller before this one \
                                         ended past its stop",
                                    )))
                                }
                                Ok(status) => Some(format!(
                                    "the end of the controller before this \
                                     one ends in {status}"
                                )),
                                Err(error) => Some(format!(
                                    "failed to end the controller before \
                                     this one: {error}"
                                )),
                            }
                        }
                        Either::Right((stopped, _)) => {
                            return stopped.map(drop);
                        }
                    };
                    if let Some(line) = line {
                        let _ = self.log.send(line).await;
                    }
                }
            }
            _ => {}
        }
        let stopped = loop {
            if successor.0.is_none() && let Err(error) = self.clear(&own).await {
                let line = format!(
                    "failed to list the releases before this one: {error}"
                );
                let _ = self.log.send(line).await;
            }
            let release = {
                let release = pin!(self.release(&own, &mut successor));
                match select(release, stopped.as_mut()).await {
                    Either::Left((release, _)) => release,
                    Either::Right((stopped, _)) => break stopped,
                }
            };
            let period = match release {
                Ok(Some(path)) => {
                    ::wasm_direct_core::tracing::info!(
                        "The release that follows the controller starts \
                         from {path:?}"
                    );
                    self.period
                }
                Ok(None) => self.period,
                Err(error) => {
                    let line = format!(
                        "failed to take the release that follows the controller: {error}"
                    );
                    let _ = self.log.send(line).await;
                    RETRY.min(self.period)
                }
            };
            let waited = pin!(async {
                if successor.0.is_some() {
                    // Give a started successor its full handover window. A
                    // fast release notification must not restart it early.
                    time::sleep(period).await.map(drop)
                } else {
                    Self::watch(period).await
                }
            });
            match select(waited, stopped.as_mut()).await {
                Either::Left((waited, _)) => waited?,
                Either::Right((stopped, _)) => break stopped,
            }
        };
        cfg_select! {
            target_os = "linux" => {
                if self.notify
                    && successor.0.is_some()
                    && let Err(error) = self.main(&successor.1).await
                {
                    let line = format!(
                        "failed to name the release that follows the main \
                         process of the service: {error}"
                    );
                    let _ = self.log.send(line).await;
                }
            }
            _ => {}
        }
        stopped.map(drop)
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
    // 하는 것을 포함한다." and "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만
    // 가능하며, OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    /// Names the release that follows, the child of a thread of the
    /// controller in procfs whose executable link ends in the name of the
    /// release of `sha256`, the main process of the service unit through
    /// `NOTIFY` `MAINPID=<its process ID>` started by the eDMA process start
    /// of wasm-direct-core: systemd-notify(1) sends as its parent, the main
    /// process of a unit of `NotifyAccess=main`, so systemd keeps the unit
    /// and every process of it once this controller ends. A status other
    /// than 0 answers a fault, a run past `NOTIFIED` ends it first, and a
    /// release absent from the children answers `NotFound`.
    #[cfg(target_os = "linux")]
    async fn main(&self, sha256: &str) -> Result<()> {
        let name = format!("{KIND}-{sha256}");
        let procfs = Mounts::read().await?.procfs()?;
        let task_directory = procfs.join(TASKS);
        let tasks = builtins::fs_stream::listdir(&task_directory).await?;
        let tasks: Vec<_> = tasks.try_collect().await?;
        let tasks = tasks
            .iter()
            .filter_map(|task| task.name().ok()?.to_str().ok());
        for task in
            tasks.filter(|task| task.bytes().all(|b| b.is_ascii_digit()))
        {
            // A file of procfs answers a statx size of zero, so its one
            // eDMA read takes the count of one page.
            let path = task_directory.join(task).join(CHILDREN);
            let options = FileOptions::default().read_only();
            let file = File::open(&path, options).await?;
            let mut children = Vec::new();
            let fd = file.as_raw_fd();
            let read = pipe::pread(fd, 0, &mut children, PAGE, false).await;
            file.close().await?;
            read?;
            for child in
                core::str::from_utf8(&children)?.split_ascii_whitespace()
            {
                let link = procfs.join(child).join(LINK);
                // A child that ended before its reap holds no link.
                let link = builtins::fs::read_link(&link).await;
                if !link.is_ok_and(|link| {
                    link.as_bytes().ends_with(name.as_bytes())
                }) {
                    continue;
                }
                let line = format!("{MAIN}{child}");
                let (line, directory) = ([&*line], &self.directory);
                let notify = system_program(NOTIFY).await?;
                let id =
                    process::spawn(&notify, &line, directory, CLOSED, CLOSED);
                let id = id.await?;
                let waited = process::wait(id, NOTIFIED).await;
                if waited.is_err() {
                    process::terminate(id).await?;
                }
                process::release(id).await?;
                if waited? != 0 {
                    return Err(ErrorKind::InvalidData.into());
                }
                return Ok(());
            }
        }
        Err(ErrorKind::NotFound.into())
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Ends every controller before this one that still stands `END` after
    /// its stop: the parent process of this controller in procfs and each
    /// parent of it in turn whose executable link names `KIND`, which
    /// started the release after it and stays past the stop that release
    /// handed it, through one `KILL` `KILLED` started by the eDMA process
    /// start of wasm-direct-core, the form of the `taskkill` of `close` on
    /// Windows. systemd then takes the main process of the unit from its PID
    /// file, which names this controller (`name`). A parent apart from a
    /// controller answers `Ok`, a status other than 0 answers a fault, and a
    /// run past `NOTIFIED` ends it first.
    #[cfg(target_os = "linux")]
    async fn close(&self) -> Result<()> {
        let held = Self::parents().await?;
        if held.is_empty() {
            return Ok(());
        }
        let mut parents = vec![KILLED];
        parents.extend(held.iter().map(String::as_str));
        let (line, directory) = (parents, &self.directory);
        let program = system_program(KILL).await?;
        let id = process::spawn(&program, &line, directory, CLOSED, CLOSED);
        let id = id.await?;
        let waited = process::wait(id, NOTIFIED).await;
        if waited.is_err() {
            process::terminate(id).await?;
        }
        process::release(id).await?;
        if waited? != 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    /// Finds the controller ancestor processes to which the grace period
    /// applies.
    #[cfg(target_os = "linux")]
    async fn parents() -> Result<Vec<String>> {
        let procfs = Mounts::read().await?.procfs()?;
        let mut ancestor = procfs.join(PROCESS);
        let mut held = Vec::new();
        loop {
            let path = ancestor.join(STAT);
            let options = FileOptions::default().read_only();
            let file = File::open(&path, options).await?;
            let mut stat = Vec::new();
            let fd = file.as_raw_fd();
            let read = pipe::pread(fd, 0, &mut stat, PAGE, false).await;
            file.close().await?;
            read?;
            // The name of the command stands in parentheses ahead of the
            // state and the process ID of the parent.
            let stat = core::str::from_utf8(&stat)?;
            let fields = stat.rsplit_once(')').map(|(_, fields)| fields);
            let parent = fields
                .and_then(|fields| fields.split_ascii_whitespace().nth(1));
            let parent = parent.ok_or(ErrorKind::InvalidData)?;
            ancestor = procfs.join(parent);
            let link = ancestor.join(LINK);
            // A parent that ended hands this controller to the service
            // manager, whose link names no controller or answers no link.
            if !builtins::fs::read_link(&link).await.is_ok_and(|link| {
                link.as_bytes()
                    .windows(KIND.len())
                    .any(|name| name == KIND.as_bytes())
            }) {
                break;
            }
            held.push(String::from(parent));
        }
        Ok(held)
    }

    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    /// Ends every controller of this machine whose image `CONTROLLERS`
    /// matches apart from this controller and each controller it descends
    /// from, through one `PKILL` `KILLED` started by the eDMA process start
    /// of wasm-direct-core, the form of the `taskkill` of `close` on Windows:
    /// a controller past its stop whose parent is launchd stands apart from
    /// every parent chain, so it ends so, and the port of the network of the
    /// account it holds comes free. A status of 0 or `UNMATCHED` answers
    /// `Ok`, another status answers a fault, and a run past `NOTIFIED` ends it
    /// first.
    #[cfg(target_os = "macos")]
    async fn close(&self) -> Result<()> {
        let (line, directory) = ([KILLED, CONTROLLERS], &self.directory);
        let program = system_program(PKILL).await?;
        let id = process::spawn(&program, &line, directory, CLOSED, CLOSED);
        let id = id.await?;
        let waited = process::wait(id, NOTIFIED).await;
        if waited.is_err() {
            process::terminate(id).await?;
        }
        process::release(id).await?;
        let waited = waited?;
        if waited != 0 && waited != UNMATCHED {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다. 특히, 프로세스를 eDMA 없이 직접
    // 생성하는 행위는 부정행위로 간주한다."
    /// Takes the release that follows the controller into its temporary
    /// directory and starts it through the eDMA process start of
    /// wasm-direct-core with the arguments of this controller, the
    /// temporary directory as its working directory and its standard
    /// streams closed, answering its path, or `None` when the manifest names
    /// no release beside its own, or when the release `successor` names by
    /// its handle and its SHA-256 ended before its handover, since its
    /// handover ends this controller; it reads the name servers and the
    /// certificate authorities of the machine at each read of the manifest,
    /// so a change of the hosts file, the name servers or the certificate
    /// authorities after the start reaches the next period; the
    /// handle of a release that ended leaves first with one warning line,
    /// so a release that falls short of its handover starts once and the
    /// controller stays on its own release. A release that still runs at
    /// the read of the period after its start took zero handover: the
    /// process works of wasm-direct-core end and reap it, one warning line
    /// names it, and its SHA-256 leaves, so the next period starts the
    /// release again.
    async fn release(
        &self,
        own: &str,
        successor: &mut (Option<u64>, String),
    ) -> Result<Option<PathBuf>> {
        if let Some(id) = successor.0 {
            let status = process::status(id).await?;
            // A successor that took up its handover runs on to its end,
            // which ends this controller.
            if status == RUNNING && HANDING.load(Ordering::Acquire) {
                return Ok(None);
            }
            if status == RUNNING {
                process::terminate(id).await?;
                process::release(id).await?;
                *successor = (None, String::new());
                let line = "the release that follows the controller ran a \
                            whole period without its handover";
                let _ = self.log.send(String::from(line)).await;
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
        let (resolver, trust) = Self::network().await?;
        let rows = Self::manifest(&resolver, &trust).await?;
        cfg_select! {
            target_os = "macos" => {
                use crate::os::macos::{
                    LocalDirectory, has_bundle_identity, local_directory,
                };

                let applications =
                    local_directory(LocalDirectory::Applications)?;
                let bundled = Self::within(
                    Self::executable()?.as_bytes(),
                    applications.as_bytes(),
                ) && has_bundle_identity();
                if let Some(package) = Self::row(&rows, "", APP_PACKAGE) {
                    if bundled && package.controller_sha256 == own {
                        return Ok(None);
                    }
                    return self.deploy_app(&resolver, &trust, package).await;
                }
                if bundled {
                    return Ok(None);
                }
                let Some(row) = Self::row(&rows, own, KIND).cloned() else {
                    return Ok(None);
                };
                self.roll(&resolver, &trust, row, KIND, successor).await
            }
            all(feature = "engine", target_os = "windows") => {
                // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                // 연결이 끊기지 않게 하는 것을 포함한다."
                // A resident row apart from the resident of this process
                // rolls the process as any release, through the whole
                // executable and the package; otherwise the engine that
                // follows enters this process on a thread of its own and
                // takes the handover of this engine there.
                let path = Self::module_path(core::ptr::null_mut())?;
                let resident = Self::file_hex(&path).await?;
                if Self::row(&rows, &resident, RESIDENT).is_some() {
                    let Some(row) = Self::row(&rows, "", WHOLE).cloned() else {
                        return Ok(None);
                    };
                    return self
                        .roll(&resolver, &trust, row, WHOLE, successor)
                        .await;
                }
                let Some(row) = Self::row(&rows, own, KIND) else {
                    return Ok(None);
                };
                if row.sha256 == successor.1 {
                    return Ok(None);
                }
                let name = format!("{KIND}-{}{LIBRARY}", row.sha256);
                let path = self.download(&resolver, &trust, row, &name);
                let path = path.await?;
                Resident::start(path.clone())?;
                successor.1.clone_from(&row.sha256);
                Ok(Some(path))
            }
            _ => {
                let Some(row) = Self::row(&rows, own, KIND).cloned() else {
                    return Ok(None);
                };
                self.roll(&resolver, &trust, row, KIND, successor).await
            }
        }
    }

    /// Installs the verified package so Installer replaces the whole app
    /// and launchd starts the executable at its permanent bundle path.
    #[cfg(target_os = "macos")]
    async fn deploy_app(
        &self,
        resolver: &Resolver,
        trust: &Trust,
        package: &Row,
    ) -> Result<Option<PathBuf>> {
        for hash in [&package.sha256, &package.controller_sha256] {
            if hash.len() != 64
                || !hash.bytes().all(|byte| {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
                })
            {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        let file = format!("{APP_PACKAGE}-{}.pkg", package.sha256);
        let path = self.download(resolver, trust, package, &file).await?;
        let args = ["-pkg", &**path, "-target", "/"];
        let installer = system_program(APP_INSTALLER).await?;
        let spawned =
            process::spawn(&installer, &args, &self.directory, CLOSED, CLOSED)
                .await;
        let installed: Result<()> = async {
            let id = spawned?;
            let status = process::wait(id, APP_INSTALL_TIMEOUT).await;
            process::release(id).await?;
            if status? != 0 {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(())
        }
        .await;
        let removed = builtins::fs::unlink(&path).await;
        installed?;
        removed?;
        Ok(None)
    }

    /// Writes the release of `row` of the kind `kind` into the temporary
    /// directory and starts it through the eDMA process start of
    /// wasm-direct-core with the arguments of this controller, the
    /// temporary directory as its working directory and its standard
    /// streams closed, and answers its path; a row whose SHA-256 the release
    /// that `successor` names already carries answers `None`.
    async fn roll(
        &self,
        resolver: &Resolver,
        trust: &Trust,
        row: Row,
        kind: &str,
        successor: &mut (Option<u64>, String),
    ) -> Result<Option<PathBuf>> {
        if row.sha256 == successor.1 {
            return Ok(None);
        }
        let name = format!("{kind}-{}", row.sha256);
        let path = self.download(resolver, trust, &row, &name).await?;
        let arguments = self.arguments.iter().map(String::as_str);
        let arguments: Vec<_> = arguments.collect();
        let directory = &self.directory;
        let id = process::spawn(&path, &arguments, directory, CLOSED, CLOSED);
        *successor = (Some(id.await?), row.sha256);
        Ok(Some(path))
    }

    /// Hands the stop at `/v1/stop` to the controller before this one over
    /// the connection `predecessor` that `precede` made to it, and closes
    /// that connection, and answers the body of its answer, the handover of
    /// its VPN owner where it carries one; a status other than 200 answers a
    /// fault. On Windows the stop names the id of the process of this
    /// controller, where that VPN owner copies the handles it hands, and a
    /// 200 reads that connection to its end first, which comes once that
    /// controller ended its owners and shut its last connections down.
    async fn hand_over(predecessor: OwnedFd) -> Result<Vec<u8>> {
        let (body, predecessor) = Self::asked(predecessor).await?;
        Self::ended(predecessor).await.map(|_| body)
    }

    /// The ask of `hand_over`: the request and its answer, the body of a
    /// 200 beside the connection; a status other than 200 closes the
    /// connection and answers a fault.
    async fn asked(predecessor: OwnedFd) -> Result<(Vec<u8>, HttpClient)> {
        let mut predecessor = HttpClient::from_fd(predecessor);
        let stop = cfg_select! {
            all(feature = "vpn", target_os = "windows") => {{
                // SAFETY: the call reads nothing and answers the id of this
                // process.
                let process = unsafe { GetCurrentProcessId() };
                format!("{STOP}{PROCESS}{process}")
            }}
            _ => String::from(STOP),
        };
        let request = predecessor.post(&stop).send().await?;
        let response = request.response().await?;
        let status = response.status();
        if status != OK {
            predecessor.close().await?;
            return Err(ErrorKind::InvalidData.into());
        }
        let body = response.body().await?;
        Ok((body, predecessor))
    }

    /// The end of `hand_over`: on Windows the read of the connection
    /// `predecessor` to its end, which comes once that controller ended its
    /// owners and shut its last connections down, then its close.
    async fn ended(predecessor: HttpClient) -> Result<Vec<u8>> {
        cfg_select! {
            target_os = "windows" => {
                let (fd, mut end) = (predecessor.as_raw_fd(), Vec::<u8>::new());
                // The read on first progress of wasm-direct-http
                // (`lib.rs:798`): zero bytes at the end of the connection, an
                // end that raises zero errors.
                while socket::recv(fd, &mut end, PAGE, true)
                    .await
                    .is_ok_and(|read| read > u64::MIN)
                {
                    end.clear();
                }
            }
            _ => {}
        }
        predecessor.close().await?;
        Ok(Vec::new())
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
    /// session) connects to the socket from the installed launchd plist, so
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
        let launchctl = system_program(LAUNCHCTL).await?;
        if !held {
            let mut line = vec![ASUSER, &*uid, &**executable];
            line.extend(arguments.iter().map(String::as_str));
            let answered = Http::ok(handle).await?.send().await;
            if let Err(error) = Self::start(&launchctl, &line, &directory).await
            {
                let line = format!(
                    "failed to hand the controller into the session: {error}"
                );
                let _ = log.send(line).await;
            }
            return answered;
        }
        let probe = system_program(TRUE).await?;
        let line = [ASUSER, &*uid, &*probe];
        if !Self::start(&launchctl, &line, &directory).await? {
            let takeover = crate::os::macos::takeover_socket().await?;
            socket::connect_unix(&takeover).await?.close().await?;
        }
        Http::ok(handle).await?.send().await
    }

    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며, OS 의존성이
    // 극도로 높은 경우 외엔 예외는 없다."
    /// Starts `program` with `line` in `directory` with its standard streams
    /// closed through the eDMA process start of wasm-direct-core, waits for
    /// its end within `HAND` and releases a start that ended; answers false
    /// for a start that ended within `HAND` with a status other than 0, and
    /// true for a start that runs past `HAND`, whose handle stays with the
    /// controller as the release of a hand keeps running.
    #[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
    async fn start(
        program: &str,
        line: &[&str],
        directory: &PathBuf,
    ) -> Result<bool> {
        let id = process::spawn(program, line, directory, CLOSED, CLOSED);
        let id = id.await?;
        if process::wait(id, HAND).await.is_err() {
            return Ok(true);
        }
        let status = process::status(id).await?;
        process::release(id).await?;
        Ok(status == 0)
    }

    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    /// Starts the release of a controller without `--tray` inside the GUI
    /// domain of the logged-in console user, using the same handover as the
    /// launch agent. This also runs on a cold start so ReplayKit is reachable
    /// even when the launch agent has already run. A fault writes a warning.
    async fn console(&self) {
        cfg_select! {
            all(feature = "http", feature = "tray", target_os = "macos") => {
                let tray = format!("{LONG}{TRAY}");
                if self.arguments.contains(&tray) {
                    return;
                }
                let started = async {
                    let Some((uid, _)) = crate::os::macos::console_user()
                    else {
                        return Ok(false);
                    };
                    let uid = format!("{uid}");
                    let launchctl = system_program(LAUNCHCTL).await?;
                    let executable = Self::executable()?;
                    let mut line = vec![ASUSER, &uid, &**executable];
                    line.extend(self.arguments.iter().map(String::as_str));
                    line.push(&tray);
                    Self::start(&launchctl, &line, &self.directory).await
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
        let procfs = Mounts::read().await?.procfs()?;
        let id = builtins::fs::read_link(&procfs.join(PROCESS)).await?;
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

    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    /// Adds `--tray-assets` with the directory of the executable of this
    /// controller to `arguments` when that executable stands packaged and
    /// they hold no such argument, so the tray of the release that follows
    /// from the temporary directory reads its icon from the package that
    /// starts it, and a release from the temporary directory passes on the
    /// directory it took.
    #[cfg(all(feature = "tray", target_os = "windows"))]
    fn assets(mut arguments: Vec<String>) -> Result<Vec<String>> {
        let assets = format!("{LONG}{ASSETS}");
        if !arguments.contains(&assets)
            && let Some(directory) = Self::package_directory()?
        {
            arguments.push(assets);
            arguments.push(directory);
        }
        Ok(arguments)
    }

    /// Resolves the first IPv4 address of the release server.
    async fn address(resolver: &Resolver, host: &str) -> Result<SocketAddr> {
        let addresses = resolver.resolve(host).await?;
        let address = addresses.first().ok_or(ErrorKind::NotFound)?;
        Ok(SocketAddr::V4(SocketAddrV4::new(*address, PORT)))
    }

    /// Reads one response within `within`. A stalled TLS exchange releases
    /// the socket and the read slot before the updater retries the manifest.
    async fn bounded(
        address: SocketAddr,
        trust: &Trust,
        host: &str,
        path: &str,
        decoder: ResponseDecoder,
        within: Duration,
    ) -> Result<Response> {
        // A read starts once the read before it ended, and the wait for it
        // counts in `within`, so no read stands beside another (`READING`).
        let mut waited = Duration::ZERO;
        while READING.swap(true, Ordering::AcqRel) {
            if waited >= within {
                return Err(ErrorKind::TimedOut.into());
            }
            time::sleep(READ_STEP).await?;
            waited += READ_STEP;
        }
        let _reading = Reading;
        let mut bound = pin!(time::sleep(within.saturating_sub(waited)));
        let expired = Rc::new(Cell::new(false));
        let late = Rc::clone(&expired);
        let connecting = spawn_local(async move {
            let socket = socket::connect_tcp(address).await?;
            if late.get() {
                let _ = socket.close().await;
                return Err(ErrorKind::TimedOut.into());
            }
            Ok::<_, wasm_direct_core::error::Error>(socket)
        });
        let socket = match select(pin!(connecting), bound.as_mut()).await {
            Either::Left((connected, _)) => connected?,
            Either::Right((bound, _)) => {
                expired.set(true);
                return bound.and(Err(ErrorKind::TimedOut.into()));
            }
        };
        let raw = socket.as_raw_fd();
        let request = HttpRequest {
            method: GET,
            host,
            path,
            headers: &[],
            body: &[],
        };
        let mut response =
            pin!(Response::fetch_over(socket, trust, request, decoder));
        match select(response.as_mut(), bound).await {
            Either::Left((response, _)) => response,
            Either::Right((bound, _)) => {
                let _ = socket::shutdown(raw).await;
                let _ = response.await;
                bound.and(Err(ErrorKind::TimedOut.into()))
            }
        }
    }

    // 교시(master 2026-12-01 20:42 KST): "끝나지도 않았는데 배포 주기 참 길다?"
    /// Waits for a new release: one held request to the front of the
    /// releases that answers `OK` when a release stands new in its manifest
    /// and `NO_CONTENT` when it held its time; either answer ends the wait,
    /// so the owner reads the manifest again, and a front that answers
    /// otherwise or a fault makes the wait the whole `period`, so a front
    /// without the request costs zero wake beyond the period.
    async fn watch(period: Duration) -> Result<()> {
        let started = builtins::clock::wall_clock_now().await?.as_millisecond();
        // 교시: "결함은 늘 우리 코드 탓" The read past `period` was dropped
        // with its eDMA work in flight; it now runs in a task of its own to
        // its end, so the bound leaves it in place of dropping it.
        let held = spawn_local(async move {
            let (resolver, trust) = Self::network().await?;
            let decoder = ResponseDecoder::new();
            let address = Self::address(&resolver, HOST).await?;
            Self::bounded(address, &trust, HOST, WATCH, decoder, period).await
        });
        // 교시: "결함은 늘 우리 코드 탓" The held read had no bound, so a
        // connection whose releases pod left without a reset held it for
        // good: both data-pond-ubuntu controllers read no manifest from
        // 2026-12-10 22:35 KST on and took none of 637, 635 and 638 while
        // the Windows controllers did. It now ends at `period`, as a fault.
        let held = pin!(held);
        let bound = pin!(time::sleep(period));
        let held = match select(held, bound).await {
            Either::Left((held, _)) => held,
            Either::Right((bound, _)) => {
                return bound.map(drop);
            }
        };
        match held {
            Ok(response)
                if response.status == OK || response.status == NO_CONTENT =>
            {
                // A front that answers immediately can otherwise keep an
                // idle controller reading the same manifest in a loop.
                let ended = builtins::clock::wall_clock_now().await?.as_millisecond();
                let elapsed = Duration::from_millis(
                    u64::try_from(ended.saturating_sub(started)).unwrap_or(0),
                );
                let floor = period.min(Duration::from_secs(1));
                let minimum = if response.status == NO_CONTENT && elapsed < floor {
                    period
                } else {
                    floor
                };
                if let Some(remaining) = minimum.checked_sub(elapsed)
                    && !remaining.is_zero()
                {
                    time::sleep(remaining).await?;
                }
                Ok(())
            }
            _ => time::sleep(period).await.map(drop),
        }
    }

    async fn network() -> Result<(Resolver, Trust)> {
        let (resolver, trust) = join(Resolver::open(), Trust::open()).await;
        Ok((resolver?, trust?))
    }

    /// Reads the manifest of the releases at `get.mobilex.kr` over one TLS
    /// connection and answers the row of the kind `kind` for the platform and
    /// the architecture of the machine whose SHA-256 differs from `own`, or
    /// `None` when that row names `own` or stands absent.
    #[cfg(test)]
    async fn follower(
        resolver: &Resolver,
        trust: &Trust,
        own: &str,
        kind: &str,
    ) -> Result<Option<Row>> {
        let rows = Self::manifest(resolver, trust).await?;
        Ok(Self::row(&rows, own, kind).cloned())
    }

    async fn manifest(resolver: &Resolver, trust: &Trust) -> Result<Vec<Row>> {
        let decoder = ResponseDecoder::new();
        let address = Self::address(resolver, HOST).await?;
        let response =
            Self::bounded(address, trust, HOST, MANIFEST, decoder, FETCHED);
        let response = response.await?;
        if response.status != OK {
            return Err(ErrorKind::InvalidData.into());
        }
        response.body.parse_json_bytes().await
    }

    fn row<'a>(rows: &'a [Row], own: &str, kind: &str) -> Option<&'a Row> {
        let row = rows.iter().find(|row| {
            (&*row.kind, &*row.platform, &*row.arch) == (kind, PLATFORM, ARCH)
        });
        row.filter(|row| row.sha256 != own)
    }

    /// Reads `path` of `host` over TLS. A release deployment's `307`
    /// opens a second connection to the same address for its blob.
    async fn follow(
        resolver: &Resolver,
        trust: &Trust,
        host: &str,
        path: &str,
    ) -> Result<Response> {
        let address = Self::address(resolver, host).await?;
        let decoder = || ResponseDecoder::with_body_capacity(RELEASE);
        let response =
            Self::bounded(address, trust, host, path, decoder(), FETCHED);
        let mut response = response.await?;
        if response.status == TEMPORARY_REDIRECT {
            let mut headers = response.headers.iter();
            let place = headers.find(|(name, _)| name == LOCATION);
            let (_, place) = place.ok_or(ErrorKind::InvalidData)?;
            let url = place.strip_prefix(SCHEME);
            let path = url.and_then(|url| url.strip_prefix(host));
            let path = path.unwrap_or(place);
            let moved =
                Self::bounded(address, trust, host, path, decoder(), FETCHED);
            response = moved.await?;
        }
        Ok(response)
    }

    /// Reads the bytes of the release of `row` from its URL through
    /// `follow`, checks them against the SHA-256 of `row`, and writes them
    /// through one eDMA write into a new file `name` of the temporary
    /// directory, with the rights of an executable on Linux and macOS,
    /// answering its path; a file of that name in the directory leaves
    /// first, so the exclusive create makes the file the owner's own and a
    /// link in its place answers a fault.
    async fn download(
        &self,
        resolver: &Resolver,
        trust: &Trust,
        row: &Row,
        name: &str,
    ) -> Result<PathBuf> {
        let url = row.url.strip_prefix(SCHEME);
        let url = url.ok_or(ErrorKind::InvalidInput)?;
        let (host, path) = url.split_at(url.find('/').unwrap_or(url.len()));
        let response = Self::follow(resolver, trust, host, path).await?;
        if response.status != OK || Self::hex(&response.body).await != row.sha256
        {
            return Err(ErrorKind::InvalidData.into());
        }
        let path = self.directory.join(name);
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
    async fn hex(bytes: &[u8]) -> String {
        // The digest yields after each part, so a release of megabytes on a
        // slow machine (DataPond-ARM: 8.9 s for 5.5 MB, the reach lost 8 s
        // at its take of 526) holds the other works of the controller apart.
        let mut sum = Context::new(&SHA256);
        for part in bytes.chunks(DIGEST_PART) {
            sum.update(part);
            ::wasm_direct_core::future::yield_now().await;
        }
        Self::finish_hex(sum)
    }

    fn finish_hex(sum: Context) -> String {
        let sum = sum.finish();
        let sum = sum.as_ref();
        let digits = b"0123456789abcdef";
        let mut hex = String::with_capacity(sum.len() * 2);
        for &byte in sum {
            hex.push(char::from(digits[usize::from(byte >> 4)]));
            hex.push(char::from(digits[usize::from(byte & 0x0f)]));
        }
        hex
    }

    /// Hashes the file through bounded eDMA reads, with one reusable buffer.
    async fn file_hex(path: &Path) -> Result<String> {
        let file = File::open(path, FileOptions::default().read_only()).await?;
        let result = async {
            let mut sum = Context::new(&SHA256);
            let mut bytes = Vec::with_capacity(DIGEST_PART);
            let mut at = 0i64;
            loop {
                let read =
                    file.read_buf(&mut bytes, at, DIGEST_PART.to_u64()).await?;
                if read == 0 {
                    return Ok(Self::finish_hex(sum));
                }
                sum.update(&bytes);
                bytes.clear();
                let read =
                    i64::try_from(read).map_err(|_| ErrorKind::FileTooLarge)?;
                at = at.checked_add(read).ok_or(ErrorKind::FileTooLarge)?;
            }
        }
        .await;
        file.close().await?;
        result
    }

    /// The SHA-256 in lowercase hex of the executable of the controller.
    async fn own() -> Result<String> {
        let executable = cfg_select! {
            target_os = "linux" => Self::executable().await?,
            _ => Self::executable()?,
        };
        Self::file_hex(&executable).await
    }

    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    /// Removes from the temporary directory each release an earlier
    /// controller started there, the files named after the SHA-256 of their
    /// executable beside `own`, the release of this controller; a removal
    /// that fails writes one warning line, and the next period removes it
    /// again, so on Windows the image of the controller before this one
    /// leaves at the first period after that controller ended.
    async fn clear(&self, own: &str) -> Result<()> {
        let entries = builtins::fs_stream::listdir(&self.directory).await?;
        let current = cfg_select! {
            all(feature = "engine", target_os = "windows") => {
                format!("{KIND}-{own}{LIBRARY}")
            }
            _ => format!("{KIND}-{own}"),
        };
        let prefix = format!("{KIND}-");
        let mut entries = pin!(entries);
        let mut releases = Vec::new();
        while let Some(entry) = entries.try_next().await? {
            if !matches!(entry.ty(), FileType::File) {
                continue;
            }
            let Some(name) =
                entry.name().ok().and_then(|name| name.to_str().ok())
            else {
                continue;
            };
            if name.len() != current.len()
                || name == current
                || !name.starts_with(&prefix)
            {
                continue;
            }
            #[cfg(all(feature = "engine", target_os = "windows"))]
            if Self::loaded(name) {
                continue;
            }
            releases.push(String::from(name));
        }
        for name in releases {
            let path = self.directory.join(&name);
            if let Err(error) = builtins::fs::unlink(&path).await {
                let line =
                    format!("failed to remove the release {name}: {error}");
                let _ = self.log.send(line).await;
            }
        }
        Ok(())
    }

    /// The executable link on the procfs mount of this process.
    #[cfg(target_os = "linux")]
    async fn executable() -> Result<PathBuf> {
        Ok(Mounts::read().await?.procfs()?.join(EXECUTABLE))
    }

    /// The path dyld keeps on macOS and the path the loader keeps on Windows.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn executable() -> Result<PathBuf> {
        cfg_select! {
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
                // An engine names the library it runs from by an address
                // inside it, and every other build its executable.
                let module = cfg_select! {
                    feature = "engine" => {{
                        let mut module = core::ptr::null_mut();
                        let inside = Self::executable as *const u16;
                        let found = unsafe {
                            crate::os::windows::GetModuleHandleExW(
                                HANDLE_FLAGS,
                                inside,
                                &mut module,
                            )
                        };
                        if found == 0 {
                            return Err(ErrorKind::NotFound.into());
                        }
                        module
                    }}
                    _ => core::ptr::null_mut(),
                };
                Self::module_path(module)
            }
        }
    }

    /// Whether the library of the file name `name` stays loaded in this
    /// process, an engine an earlier release entered that the resident keeps
    /// for the life of the process and the loader keeps from removal.
    #[cfg(all(feature = "engine", target_os = "windows"))]
    fn loaded(name: &str) -> bool {
        let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut module = core::ptr::null_mut();
        let named = unsafe {
            crate::os::windows::GetModuleHandleExW(
                LOADED_FLAGS,
                name.as_ptr(),
                &mut module,
            )
        };
        named != 0
    }

    /// The path of the executable of this process: the image the loader
    /// started, the resident beside an engine, where `executable` names the
    /// library of an engine; `close`, `deploy` and `assets` read it, so an
    /// engine ends the controllers apart from its resident and takes its
    /// resident in the package for packaged (DataPond-ARM, 527: an engine
    /// read as unpackaged started the update task, whose installer ended the
    /// resident).
    #[cfg(target_os = "windows")]
    fn image() -> Result<PathBuf> {
        cfg_select! {
            feature = "engine" => Self::module_path(core::ptr::null_mut()),
            _ => Self::executable(),
        }
    }

    /// The path the loader keeps for the module `module` of this process,
    /// its executable for null, with `\` between its parts.
    #[cfg(target_os = "windows")]
    fn module_path(module: *mut core::ffi::c_void) -> Result<PathBuf> {
        let mut name = [0; NAME];
        let length = unsafe {
            crate::os::windows::GetModuleFileNameW(
                module,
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
    #[cfg(target_os = "linux")]
    use super::{
        Mounts,
        consts::{FIELDS, PROCESS},
    };
    use core::sync::atomic::Ordering;

    use super::{
        READING, Row, Update,
        consts::{ARCH, HOST, KIND, PLATFORM, RELEASE, RUNNING},
    };

    /// The body of a release holds the bundle of macOS of release 628,
    /// 160,150,884 bytes, which the cap of 64 MiB turned into invalid data
    /// at each period of Datas-iMac.
    #[test]
    fn release_body_holds_the_bundle_of_macos() {
        const { assert!(RELEASE >= 160_150_884) };
    }

    /// The restart task uses the application ID independently of the
    /// controller's installation directory.
    #[test]
    fn a_crash_of_the_packaged_controller_starts_it_again() {
        let package = r"Z:\Packages\opaque";
        let image = r"z:\Packages\opaque\Controller's Tools & Files.exe";
        let name = Update::windows_package_image_name(image, package).unwrap();
        let explorer = r"E:\System & Tools\explorer.exe";
        let application = "Example.Controller_testpublisher!Recovery";
        let definition = Update::restart_definition(application, explorer, name);
        assert!(definition.contains(
            r"<Command>E:\System &amp; Tools\explorer.exe</Command>"
        ));
        let target =
            r"<Arguments>shell:AppsFolder\Example.Controller_testpublisher!Recovery</Arguments>";
        assert!(definition.contains(target));
        assert!(definition.contains(
            "*[System[Provider[@Name='Application Error'] and (EventID=1000)]] \
             and *[EventData[Data=\"Controller's Tools &amp;amp; Files.exe\"]]"
        ));
        assert!(definition.contains(
            "<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege\
             </RunLevel>"
        ));
        assert!(definition.contains("<Delay>PT30S</Delay>"));
        assert!(definition.starts_with('\u{feff}'));
        assert!(definition.ends_with("</Task>"));
        let temporary = r"Z:\Temp\wasm-direct-controller-copy.exe";
        assert!(Update::windows_package_image_name(temporary, package).is_none());
        let loose = r"Z:\Packages\opaque-copy\wasm-direct-controller.exe";
        assert!(Update::windows_package_image_name(loose, package).is_none());
    }

    /// The paths of the controller of the cases.
    fn args() -> Args {
        #[cfg(target_os = "linux")]
        let logs = {
            let matches = Command::new("controller")
                .arg(super::Arg::new("home").env("HOME").required(true))
                .get_matches_from(["controller"]);
            let home = matches.get_one::<String>("home").unwrap();
            PathBuf::try_from(home.as_str()).unwrap()
        };
        #[cfg(not(target_os = "linux"))]
        let logs = PathBuf::try_from("/logs").unwrap();
        Args {
            settings: PathBuf::try_from("/settings.json").unwrap(),
            logs,
        }
    }

    /// A read whose front accepts the connection and answers nothing ends at
    /// its bound as `TimedOut` in place of holding the update owner for good
    /// (642: both data-pond-ubuntu ran the executable of 641 for 28 min
    /// without the deployment of its package).
    #[test]
    fn a_read_the_front_leaves_unanswered_ends_at_its_bound() {
        /// The address of the silent front of the case.
        const SILENT: SocketAddr = SocketAddr::V4(
            core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 17_342),
        );

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let listener = builtins::socket::bind_tcp(SILENT).await.unwrap();
            builtins::socket::listen(listener.as_raw_fd(), 1)
                .await
                .unwrap();
            let trust = Trust::open().await.unwrap();
            let decoder = wasm_direct_http::wire::ResponseDecoder::new();
            let bound = Duration::from_millis(200);
            let read =
                Update::bounded(SILENT, &trust, HOST, "/", decoder, bound);
            let read = read.await;
            let kind = *read.err().unwrap().kind();
            assert_eq!(kind, wasm_direct_core::error::ErrorKind::TimedOut);
            listener.close().await.unwrap();
        });
    }

    /// A stalled peer must release the read slot even while its listener
    /// stays open, so the next manifest check can connect.
    #[test]
    fn a_timed_out_read_releases_the_next_manifest_check() {
        /// The address of the silent front of the case.
        const SILENT: SocketAddr = SocketAddr::V4(
            core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 17_343),
        );

        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let listener = builtins::socket::bind_tcp(SILENT).await.unwrap();
            builtins::socket::listen(listener.as_raw_fd(), 4)
                .await
                .unwrap();
            let trust = Trust::open().await.unwrap();
            let bound = Duration::from_millis(200);
            let decoder = wasm_direct_http::wire::ResponseDecoder::new();
            let first =
                Update::bounded(SILENT, &trust, HOST, "/", decoder, bound);
            let kind = *first.await.err().unwrap().kind();
            assert_eq!(kind, wasm_direct_core::error::ErrorKind::TimedOut);
            assert!(!READING.load(Ordering::Acquire));
            let decoder = wasm_direct_http::wire::ResponseDecoder::new();
            let second =
                Update::bounded(SILENT, &trust, HOST, "/", decoder, bound);
            let kind = *second.await.err().unwrap().kind();
            assert_eq!(kind, wasm_direct_core::error::ErrorKind::TimedOut);
            assert!(!READING.load(Ordering::Acquire));
            listener.close().await.unwrap();
        });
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

    /// The fields of an os-release(5) text that choose the package of the
    /// machine: a quoted value reads without its quotes, a bare one as it
    /// stands, and a key no line names answers `None`.
    /// A release under the temporary directory deploys its package, and the
    /// executable of the package or a sibling directory does not (640).
    #[test]
    fn a_release_of_the_temporary_directory_deploys() {
        let release = b"/tmp/wasm-direct-controller-1aa13dcbc896d1bb";
        assert!(Update::within(release, b"/tmp"));
        assert!(Update::within(release, b"/tmp/"));
        let packaged = b"/opt/wasm-direct/bin/wasm-direct-controller";
        assert!(!Update::within(packaged, b"/tmp"));
        assert!(!Update::within(b"/tmpx/wasm-direct-controller-1", b"/tmp"));
    }

    /// The executable of a controller reads through the link of procfs, so
    /// a release in the directory of its executable stands temporary there
    /// and in procfs not (642: `/proc/self/exe` itself stood in no
    /// temporary directory and no release deployed its package).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_executable_reads_through_the_link_of_procfs() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let link = Update::executable().await.unwrap();
            let path = builtins::fs::read_link(&link).await.unwrap();
            let bytes = path.as_bytes();
            let end = bytes.iter().rposition(|byte| *byte == b'/').unwrap();
            let directory = core::str::from_utf8(&bytes[..end]).unwrap();
            let directory = PathBuf::try_from(directory).unwrap();
            assert!(Update::temporary(&directory).await);
            let procfs = Mounts::read().await.unwrap().procfs().unwrap();
            let procfs = procfs.join(PROCESS);
            assert!(!Update::temporary(&procfs).await);
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fields_of_the_distribution() {
        let release = "NAME=\"Ubuntu\"\nVERSION_ID=\"26.04\"\nID=ubuntu\n\
                       ID_LIKE='debian'\n";
        let fields = FIELDS.map(|key| Update::field(release, key));
        assert_eq!(fields, [Some("ubuntu"), Some("debian"), Some("26.04")]);
        assert_eq!(Update::field("ID=arch\n", FIELDS[2]), None);
        assert_eq!(Update::field("VERSION_ID=\"\"\n", FIELDS[2]), None);
        assert_eq!(
            Update::field("VERSION_ID=1\nVERSION_ID=2\n", FIELDS[2]),
            Some("2"),
        );
    }

    /// The release of the controller: the manifest at `get.mobilex.kr` holds
    /// one row of the controller for the platform and the architecture of
    /// the machine, its download URL under `get.mobilex.kr` and its SHA-256
    /// of 64 lowercase hex digits, and a controller whose own SHA-256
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
            let row = Update::follower(&resolver, &trust, &own, KIND).await;
            let row = row.unwrap().unwrap();
            assert_eq!((&*row.platform, &*row.arch), (PLATFORM, ARCH));
            let lower = |digit: u8| matches!(digit, b'0'..=b'9' | b'a'..=b'f');
            assert!(row.sha256.len() == 64 && row.sha256.bytes().all(lower));
            let downloads = format!("https://{HOST}/downloads/{KIND}-");
            let blob =
                format!("https://{HOST}/downloads/blobs/{}.blob", row.sha256);
            assert!(
                row.url == blob || row.url.starts_with(&downloads),
                "{}",
                row.url
            );
            assert!(row.url.contains(&*row.sha256), "{}", row.url);
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            let name = format!("{KIND}-{}", row.sha256);
            let first = update.download(&resolver, &trust, &row, &name);
            let first = first.await.unwrap();
            let path = update.download(&resolver, &trust, &row, &name);
            let path = path.await.unwrap();
            assert_eq!(&*first, &*path);
            println!("RELEASE {path:?}");
            let bytes = fs::read(&path).await.unwrap();
            assert_eq!(Update::hex(&bytes).await, row.sha256);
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
            let row =
                Update::follower(&resolver, &trust, &row.sha256, KIND).await;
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
            let args_for_release = args();
            let update =
                Update::open(&args_for_release, &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            assert_eq!(update.period.as_secs(), 3600);
            let arguments = [
                "--settings",
                &args_for_release.settings,
                "--logs",
                &args_for_release.logs,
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
            let disabled = ["controller", "--update", "--no-update"];
            let switches = command.clone().try_get_matches_from(disabled);
            let closed =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            assert!(closed.unwrap().is_none());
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
            let row = Update::follower(&resolver, &trust, &own, KIND).await;
            let row = row.unwrap().unwrap();
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            let program = cfg_select! {
                target_os = "linux" => Update::executable().await.unwrap(),
                _ => Update::executable().unwrap(),
            };
            let id = process::spawn(
                &program,
                &["--list"],
                &update.directory,
                "",
                "",
            );
            let id = id.await.unwrap();
            while process::status(id).await.unwrap() == RUNNING {
                time::sleep(Duration::from_millis(10)).await.unwrap();
            }
            let mut successor = (Some(id), row.sha256.clone());
            let release = update.release(&own, &mut successor);
            assert!(release.await.unwrap().is_none());
            assert_eq!(successor, (None, row.sha256.clone()));
            let path = update.directory.join(&format!("{KIND}-{}", row.sha256));
            assert!(builtins::fs::statx(&path).await.is_err());
            update.queue.rx.close().await.unwrap();
            update.queue.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    /// A release that still runs at the read of the period after its start
    /// took zero handover: the read ends and reaps it, names it in one
    /// warning line, leaves its SHA-256 and answers no release, so the next
    /// period starts it again.
    #[test]
    fn release_that_runs_past_its_period() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let update = update.unwrap().unwrap();
            let (program, line): (PathBuf, &[&str]) = cfg_select! {
                windows => (
                    PathBuf::try_from(
                        crate::os::windows::system_program("ping.exe").unwrap(),
                    ).unwrap(),
                    &["-n", "60", "127.0.0.1"],
                ),
                any(target_os = "linux", target_os = "macos") => (
                    crate::os::system_program("sleep").await.unwrap(),
                    &["60"],
                ),
                _ => (PathBuf::try_from("sleep").unwrap(), &["60"]),
            };
            let id = process::spawn(&program, line, &update.directory, "", "");
            let mut successor = (Some(id.await.unwrap()), String::from("60"));
            let release = update.release("", &mut successor);
            assert!(release.await.unwrap().is_none());
            assert_eq!(successor, (None, String::new()));
            let line = log.rx.next().await.unwrap();
            assert!(line.contains("whole period"), "{line}");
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
    /// it; on Windows the hand over ends once that controller shuts the
    /// connection down.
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

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라."
    /// A controller before this one that takes the connection and answers
    /// nothing to the stop leaves the stop of the update owner beside the
    /// hand over, so the owner ends at once at its stop.
    #[test]
    fn stop_beside_a_silent_controller_before() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], 17_326));
        runtime.block_on(async {
            let router = StaticHttpRouter::<&str>::default();
            let silent = HttpServer::bind_with_router(address, 8, router).await;
            let silent = silent.unwrap();
            let predecessor = builtins::socket::connect_tcp(address).await;
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let update =
                Update::open(&args(), &switches.unwrap(), log.tx.detach())
                    .await;
            let mut update = update.unwrap().unwrap();
            update.predecessor = Some(predecessor.unwrap());
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let stop = update.stop();
            let (ended, stopped) =
                join(update.run(root.tx.detach()), stop).await;
            ended.unwrap();
            stopped.unwrap();
            silent.close().await.unwrap();
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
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
            let procfs = Mounts::read().await.unwrap().procfs().unwrap();
            let thread = procfs.join("thread-self");
            let thread = builtins::fs::read_link(&thread).await.unwrap();
            let id = core::str::from_utf8(&id).unwrap();
            println!("PID {id} THREAD {thread:?}");
            assert!(thread.starts_with(&format!("{id}/")), "{id}");
            builtins::fs::unlink(&path).await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_named_the_main_process() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Update::switch(Command::new("controller"));
            let socket = "/run/systemd/notify";
            let named =
                ["controller", "--update", "--update-notify-socket", socket];
            let switches = command.try_get_matches_from(named).unwrap();
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let args = args();
            let update = Update::open(&args, &switches, log.tx.detach());
            let update = update.await.unwrap().unwrap();
            assert!(update.notify);
            let path = update.directory.join(&format!("{KIND}-cases"));
            let sleep = crate::os::system_program("sleep").await.unwrap();
            let file = fs::File::create(&path, false).await.unwrap();
            file.write_all(&fs::read(&sleep).await.unwrap())
                .await
                .unwrap();
            Update::rights(&file).unwrap();
            file.close().await.unwrap();
            let id = process::spawn(&path, &["5"], &update.directory, "", "");
            let id = id.await.unwrap();
            let absent = update.main("absent").await.unwrap_err();
            let found = update.main("cases").await.unwrap_err();
            process::terminate(id).await.unwrap();
            process::release(id).await.unwrap();
            builtins::fs::unlink(&path).await.unwrap();
            println!("ABSENT {absent:?} FOUND {found:?}");
            let kind = wasm_direct_core::error::ErrorKind::NotFound;
            assert_eq!(*absent.kind(), kind);
            let kind = wasm_direct_core::error::ErrorKind::InvalidData;
            assert_eq!(*found.kind(), kind);
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parent_apart_from_a_controller() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Update::switch(Command::new("controller"));
            let switches =
                command.try_get_matches_from(["controller", "--update"]);
            let switches = switches.unwrap();
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            let args = args();
            let update = Update::open(&args, &switches, log.tx.detach());
            let update = update.await.unwrap().unwrap();
            // The parent of the cases, cargo, stays.
            update.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
