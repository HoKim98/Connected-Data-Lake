//! The automatic update of the controller.

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

/// The processor architecture of the machine, chosen at build time.
pub(super) const ARCH: &str = cfg_select! {
    target_arch = "aarch64" => "aarch64",
    target_arch = "x86_64" => "x86_64",
};

/// The subcommand of `LAUNCHCTL` that runs a program inside the gui domain
/// of a user (launchctl(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const ASUSER: &str = "asuser";

/// The path of each standard stream of the release that follows: empty, so
/// the process start of wasm-direct-core leaves the stream closed.
pub(super) const CLOSED: &str = "";

/// The option of `SHELL` that runs its next argument as the command line
/// (sh(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const COMMAND: &str = "-c";

/// The command line of `SHELL` through which a launch daemon that took the
/// stop of the controller before it starts its release with its arguments
/// inside the gui domain of the console user, whom the owner of
/// `/dev/console` names (stat(1)); the login window (0) takes zero start.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const CONSOLE: &str = "u=$(/usr/bin/stat -f %u /dev/console) && \
                                  [ \"$u\" != 0 ] && \
                                  exec /bin/launchctl asuser \"$u\" \"$@\"";

/// The address of the local HTTP owner of the controller, the
/// `controllerUrl` of the console, `http://127.0.0.1:17832`, as the `ADDRESS`
/// of the local HTTP owner names it.
pub(super) const CONTROLLER: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

/// The temporary directory the release that follows lands in where its
/// environment value stands absent.
pub(super) const DIRECTORY: &str = cfg_select! {
    windows => "C:\\Windows\\Temp",
    _ => "/tmp",
};

/// The environment value that names the temporary directory of the
/// process: `TMPDIR` of POSIX on Linux and macOS, `TEMP` on Windows.
pub(super) const DIRECTORY_ENV: &str = cfg_select! {
    windows => "TEMP",
    _ => "TMPDIR",
};

/// The argument of the directory of the release that follows,
/// `--update-directory`.
pub(super) const DIRECTORY_ID: &str = "update-directory";

/// The environment value of the switch of the subsystem.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_UPDATE";

/// The link of procfs to the executable of the calling process
/// (proc_pid_exe(5)).
#[cfg(target_os = "linux")]
pub(super) const EXECUTABLE: &str = "/proc/self/exe";

/// The rights of the release that follows on Linux and macOS: every right
/// of its owner, and read and run for every other user, as the packages
/// install the controller.
#[cfg(unix)]
pub(super) const EXECUTABLE_MODE: u16 = 0o755;

/// The method that reads the manifest (RFC 9110 clause 9.3.1).
pub(super) const GET: &str = "GET";

/// The milliseconds of the eDMA process wait on `LAUNCHCTL` `ASUSER` of a
/// hand: 2 s, within which an asuser start in the bootstrap of an ended
/// session ends (141) while the release of a hand keeps running.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const HAND: u32 = 2_000;

/// The host that publishes the releases of the controller.
pub(super) const HOST: &str = "get.mobilex.kr";

/// The switch of the subsystem, `--update`.
pub(super) const ID: &str = "update";

/// The kind of the rows of the controller in the manifest.
pub(super) const KIND: &str = "wasm-direct-controller";

/// The interface of launchd that starts the release of the controller
/// inside the gui domain of the console user (launchctl(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const LAUNCHCTL: &str = "/bin/launchctl";

/// The name of the response header of the place of a redirect (RFC 9110
/// clause 10.2.2), lowercase as `Response` keeps it.
pub(super) const LOCATION: &str = "location";

/// The argument of the directory of the log files of the controller, as the
/// arguments of the controller name it.
pub(super) const LOGS_ID: &str = "logs";

/// The prefix of the long form of an argument of Clap.
pub(super) const LONG: &str = "--";

/// The path of the manifest of the releases on `HOST`.
pub(super) const MANIFEST: &str = "/downloads/manifest.json";

/// The longest path of the executable of the controller its platform names:
/// the `MAXPATHLEN` of macOS (sys/param.h) and the 32,767 UTF-16 units of a
/// long path of Windows with its NUL.
#[cfg(not(target_os = "linux"))]
pub(super) const NAME: usize = cfg_select! {
    target_os = "macos" => 1024,
    _ => 32_768,
};

/// The status of a whole answer (RFC 9110 clause 15.3.1).
pub(super) const OK: u16 = 200;

/// The seconds between two reads of the manifest by default: "컨트롤러는
/// 30분 단위 주기로 버전을 확인해 무중단 롤아웃을 한다."
pub(super) const PERIOD: &str = "1800";

/// The environment value of the period of the subsystem.
pub(super) const PERIOD_ENV: &str = "WASM_DIRECT_CONTROLLER_UPDATE_PERIOD";

/// The argument of the period of the subsystem, `--update-period`.
pub(super) const PERIOD_ID: &str = "update-period";

/// The environment value systemd hands a service whose unit names
/// `PIDFile=`: the path of that file (systemd.exec(5)).
#[cfg(target_os = "linux")]
pub(super) const PID_ENV: &str = "PIDFILE";

/// The argument of the PID file of the service unit of the controller.
#[cfg(target_os = "linux")]
pub(super) const PID_ID: &str = "update-pid-file";

/// The operating system of the machine, chosen at build time.
pub(super) const PLATFORM: &str = cfg_select! {
    target_os = "linux" => "linux",
    target_os = "macos" => "macos",
    windows => "windows",
};

/// The port of HTTPS (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The link of procfs that names the process ID of the calling process
/// (proc_pid(5)).
#[cfg(target_os = "linux")]
pub(super) const PROCESS: &str = "/proc/self";

/// The messages the pipe of the update owner holds at once: its stop.
pub(super) const QUEUE: i32 = 1;

/// The bytes the body of a release holds at most: 64 MiB, above the
/// 26,260,992 bytes of the largest release the manifest names (Windows
/// x86_64) and the 16 MiB of `ResponseDecoder::new` of wasm-direct-http.
pub(super) const RELEASE: usize = 64 << 20;

/// The status `builtins::process::status` of wasm-direct-core answers while
/// its process runs.
pub(super) const RUNNING: i32 = -1;

/// The scheme of the URL of a release.
pub(super) const SCHEME: &str = "https://";

/// The route of the hand into the session of a console user on the local
/// HTTP owner, which the launch agent of the package asks at each login.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const SESSION: &str = "^/v1/session$";

/// The argument of the single JSON settings file of the controller, as the
/// arguments of the controller name it.
pub(super) const SETTINGS_ID: &str = "settings";

/// The Bourne shell that runs `CONSOLE`, also its `$0` (sh(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const SHELL: &str = "/bin/sh";

/// The path of the stop of the controller on its local HTTP owner.
pub(super) const STOP: &str = "/v1/stop";

/// The Unix socket of the takeover daemon of the package
/// (`deploy/controller/macos/takeover.plist`), at whose connection launchd
/// starts the launch daemon of the controller in the system domain.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const TAKEOVER: &str = "/var/run/data-pond.sock";

/// The status of a download the release deployment answers with the place
/// of its blob (RFC 9110 clause 15.4.8).
pub(super) const TEMPORARY_REDIRECT: u16 = 307;

/// The switch of the menu bar, `--tray`, which the release in the session
/// of the console user takes.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const TRAY: &str = "tray";

/// The program that `LAUNCHCTL` `ASUSER` runs for a hand that a controller
/// with `TRAY` takes: it ends 0 inside the gui domain of a live session and
/// leaves the controller as the one of that session (true(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const TRUE: &str = "/usr/bin/true";

/// The milliseconds of one eDMA process wait on the release that follows
/// the controller on Linux and macOS: 120 s.
#[cfg(not(target_os = "windows"))]
pub(super) const WAIT: u32 = 120_000;
