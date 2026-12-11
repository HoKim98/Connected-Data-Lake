//! The automatic update of the controller.

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use core::time::Duration;

/// The processor architecture of the machine, chosen at build time.
pub(super) const ARCH: &str = cfg_select! {
    target_arch = "aarch64" => "aarch64",
    target_arch = "x86_64" => "x86_64",
};

/// The argument of the directory of the package of a packaged controller on
/// Windows, `--tray-assets`, where the tray of the release that follows it
/// from the temporary directory reads its icon.
#[cfg(all(feature = "tray", target_os = "windows"))]
pub(super) const ASSETS: &str = "tray-assets";

/// The subcommand of `LAUNCHCTL` that runs a program inside the gui domain
/// of a user (launchctl(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const ASUSER: &str = "asuser";

/// The file of procfs that lists the process IDs of the children of one
/// thread (proc_pid_task(5)).
#[cfg(target_os = "linux")]
pub(super) const CHILDREN: &str = "children";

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

/// The filter of `TASKKILL` and the pattern of `PKILL` of the images of
/// every controller: the packaged `wasm-direct-controller` and each release
/// a controller started from its temporary directory, named after `KIND`
/// and its SHA-256.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(super) const CONTROLLERS: &str = cfg_select! {
    target_os = "macos" => "^wasm-direct-controller",
    target_os = "windows" => "IMAGENAME eq wasm-direct-controller*",
};

/// The bytes the SHA-256 of a release takes between two yields of the
/// controller: 64 KiB.
pub(super) const DIGEST_PART: usize = 64 << 10;

/// The temporary directory the release that follows lands in where its
/// environment value stands absent: `/tmp` of POSIX on Linux and macOS, and
/// none on Windows, whose system names it in `TEMP` of every process on
/// whatever volume it installed to.
pub(super) const DIRECTORY: Option<&str> = cfg_select! {
    windows => None,
    _ => Some("/tmp"),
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

/// The path under `HOST` of the published files the table `INSTALLERS`
/// names.
#[cfg(target_os = "linux")]
pub(super) const DOWNLOADS: &str = "/downloads/";

/// The longest wait of a controller for the answer of the controller before
/// it to its stop, and on Linux, macOS and Windows for the end of that
/// controller after its stop: 120 s.
pub(super) const END: Duration = Duration::from_secs(120);

/// The longest read of the manifest, the installers table or the bytes of a
/// release or a package over one connection, past which the read answers
/// `TimedOut` and its work runs on in a task of its own: 120 s.
pub(super) const FETCHED: Duration = Duration::from_secs(120);

/// The step of the wait of a read of `FETCHED` for the read before it,
/// which still runs past its own bound: 1 s.
pub(super) const READ_STEP: Duration = Duration::from_secs(1);

/// The tries of the deployment of the package of a release whose read timed
/// out, `RETRY` apart: 3.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(super) const DEPLOYS: u32 = 3;

/// The switches of `TASKKILL`: the force that ends a process at once, and the
/// switch ahead of each filter of the processes it ends.
#[cfg(target_os = "windows")]
pub(super) const ENDING: [&str; 2] = ["/f", "/fi"];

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

/// The keys of os-release(5) that name the distribution, the distributions
/// it derives from and its release, the fields install.sh reads.
#[cfg(target_os = "linux")]
pub(super) const FIELDS: [&str; 3] = ["ID=", "ID_LIKE=", "VERSION_ID="];

/// The method that reads the manifest (RFC 9110 clause 9.3.1).
pub(super) const GET: &str = "GET";

/// The milliseconds of the eDMA process wait on `LAUNCHCTL` `ASUSER` of a
/// hand: 2 s, within which an asuser start in the bootstrap of an ended
/// session ends (141) while the release of a hand keeps running.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const HAND: u32 = 2_000;

/// The flags of `GetModuleHandleExW` that name the engine library by an
/// address inside it and leave its count of loads as it stands:
/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` (4) and
/// `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT` (2).
#[cfg(all(feature = "engine", target_os = "windows"))]
pub(super) const HANDLE_FLAGS: u32 = 4 | 2;

/// The host that publishes the releases of the controller.
pub(super) const HOST: &str = "get.mobilex.kr";

/// The switch of the subsystem, `--update`.
pub(super) const ID: &str = "update";

/// An explicit opt-out for a controller started for release validation.
pub(super) const DISABLE_ID: &str = "no-update";

/// The table under `HOST` of the native packages of the release, one row
/// per package: platform, distribution, release, architecture, format,
/// SHA-256 and file name, apart by tabs (publish.sh).
#[cfg(target_os = "linux")]
pub(super) const INSTALLERS: &str = "/downloads/installers.tsv";

/// The program that sends a signal to each process its arguments name past
/// the signal (kill(1)).
#[cfg(target_os = "linux")]
pub(super) const KILL: &str = "/bin/kill";

/// The argument of `KILL` ahead of the process ID and of `PKILL` ahead of
/// its pattern: the signal that ends a process at once and that no process
/// catches (signal(7)).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) const KILLED: &str = "-KILL";

/// The kind of the rows of the controller in the manifest, the engine
/// library of the resident for an engine of Windows.
pub(super) const KIND: &str = cfg_select! {
    all(feature = "engine", target_os = "windows") => {
        "wasm-direct-controller-engine"
    }
    _ => "wasm-direct-controller",
};

/// The extension of the engine library a release of an engine is written
/// under, which the loader of Windows asks for on a name without one.
#[cfg(all(feature = "engine", target_os = "windows"))]
pub(super) const LIBRARY: &str = ".dll";

/// The flag of `GetModuleHandleExW` that names a library loaded in this
/// process by its file name and leaves its count of loads as it stands:
/// `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT` (2); an engine the
/// resident keeps loaded stays out of the clearing of older releases.
#[cfg(all(feature = "engine", target_os = "windows"))]
pub(super) const LOADED_FLAGS: u32 = 2;

/// The kind of the row of the resident of Windows, the executable that
/// enters the engine library in the package.
#[cfg(all(feature = "engine", target_os = "windows"))]
pub(super) const RESIDENT: &str = "wasm-direct-controller-resident";

/// The kind of the row of the whole executable of the controller, which a
/// rollout starts from its temporary directory.
#[cfg(all(feature = "engine", target_os = "windows"))]
pub(super) const WHOLE: &str = "wasm-direct-controller";

/// The interface of launchd that starts the release of the controller
/// inside the gui domain of the console user (launchctl(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const LAUNCHCTL: &str = "/bin/launchctl";

/// The link of procfs to the executable of a process (proc_pid_exe(5)).
#[cfg(target_os = "linux")]
pub(super) const LINK: &str = "exe";

/// The name of the response header of the place of a redirect (RFC 9110
/// clause 10.2.2), lowercase as `Response` keeps it.
pub(super) const LOCATION: &str = "location";

/// The argument of the directory of the log files of the controller, as the
/// arguments of the controller name it.
pub(super) const LOGS_ID: &str = "logs";

/// The prefix of the long form of an argument of Clap.
pub(super) const LONG: &str = "--";

/// The assignment that names the main process of a service unit to the
/// service manager (sd_notify(3)).
#[cfg(target_os = "linux")]
pub(super) const MAIN: &str = "MAINPID=";

/// The path of the manifest of the releases on `HOST`.
pub(super) const MANIFEST: &str = "/downloads/manifest.json";

/// The executable and package manager of the installed macOS bundle.
#[cfg(target_os = "macos")]
pub(super) const APP_EXECUTABLE: &str =
    "/Applications/Data Pond.app/Contents/MacOS/wasm-direct-controller";
#[cfg(target_os = "macos")]
pub(super) const APP_PACKAGE: &str = "wasm-direct-controller-bundle";
#[cfg(target_os = "macos")]
pub(super) const APP_INSTALLER: &str = "/usr/sbin/installer";
#[cfg(target_os = "macos")]
pub(super) const APP_INSTALL_TIMEOUT: u32 = 120_000;

/// The package manager of each format of `INSTALLERS` and its arguments
/// ahead of the path of the package, the forms of install.sh.
#[cfg(target_os = "linux")]
pub(super) const MANAGERS: [(&str, &str, &[&str]); 3] = [
    ("deb", "/usr/bin/apt-get", &["install", "-y", "--reinstall"]),
    ("pacman", "/usr/bin/pacman", &["--upgrade", "--noconfirm"]),
    ("rpm", "/usr/bin/dnf", &["install", "-y"]),
];

/// The longest path of the executable of the controller its platform names:
/// the `MAXPATHLEN` of macOS (sys/param.h) and the 32,767 UTF-16 units of a
/// long path of Windows with its NUL.
#[cfg(not(target_os = "linux"))]
pub(super) const NAME: usize = cfg_select! {
    target_os = "macos" => 1024,
    _ => 32_768,
};

/// The milliseconds of the eDMA process wait on `NOTIFY`, `KILL`, `PKILL`
/// and `RUNNER`: 5 s, within which systemd-notify(1) ends once the service
/// manager took its message, kill(1) and pkill(1) once the kernel took
/// their signals, and systemd-run(1) once its unit started.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) const NOTIFIED: u32 = 5_000;

/// The program that sends a message to the service manager as its parent
/// process, the main process of a unit of `NotifyAccess=main`
/// (systemd-notify(1)).
#[cfg(target_os = "linux")]
pub(super) const NOTIFY: &str = "/usr/bin/systemd-notify";

/// The environment value systemd hands a service whose unit takes messages
/// from it: the path of the socket of those messages (systemd.exec(5)).
#[cfg(target_os = "linux")]
pub(super) const NOTIFY_ENV: &str = "NOTIFY_SOCKET";

/// The argument of the socket of the messages to the service manager.
#[cfg(target_os = "linux")]
pub(super) const NOTIFY_ID: &str = "update-notify-socket";

/// The status of a whole answer (RFC 9110 clause 15.3.1).
pub(super) const OK: u16 = 200;

/// The file of the distribution of the machine (os-release(5)).
#[cfg(target_os = "linux")]
pub(super) const OS_RELEASE: &str = "/etc/os-release";

/// The filter of `TASKKILL` ahead of the image of this controller: the
/// processes of every other image.
#[cfg(target_os = "windows")]
pub(super) const OTHER: &str = "IMAGENAME ne ";

/// The end of the path of the executable of a packaged controller on
/// Windows, the image the package of the installer registers.
#[cfg(target_os = "windows")]
pub(super) const PACKAGED: &str = r"\wasm-direct-controller.exe";

/// The bytes of one read of the connection to the controller before this
/// one on Windows while it ends, and of the children file of a thread in
/// procfs on Linux, the page the reads of `Mount::take` take.
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(super) const PAGE: u64 = 4_096;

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

/// The program of macOS that sends a signal to every process whose name
/// its pattern matches, apart from itself and each process it descends from
/// (pkill(1), the default without `-a`).
#[cfg(target_os = "macos")]
pub(super) const PKILL: &str = "/usr/bin/pkill";

/// The port of HTTPS (RFC 9110 clause 4.2.2).
pub(super) const PORT: u16 = 443;

/// The link of procfs that names the process ID of the calling process
/// (proc_pid(5)).
#[cfg(target_os = "linux")]
pub(super) const PROCESS: &str = "/proc/self";

/// The directory of procfs that holds one directory per process (proc(5)).
#[cfg(target_os = "linux")]
pub(super) const PROCESSES: &str = "/proc";

/// The messages the pipe of the update owner holds at once: its stop.
pub(super) const QUEUE: i32 = 1;

/// The quotes around a value of os-release(5).
#[cfg(target_os = "linux")]
pub(super) const QUOTES: [char; 2] = ['"', '\''];

/// The bytes the body of a release holds at most: 256 MiB, above the
/// 160,150,884 bytes of the largest release the manifest names (the bundle
/// of macOS on release 628, whose body past 64 MiB ended each period of
/// Datas-iMac in invalid data from release 624 on) and the 16 MiB of
/// `ResponseDecoder::new` of wasm-direct-http.
pub(super) const RELEASE: usize = 256 << 20;

/// The release of a distribution whose os-release(5) names none, the one
/// release of a rolling distribution in `INSTALLERS`.
#[cfg(target_os = "linux")]
pub(super) const ROLLING: &str = "rolling";

/// The arguments of `SCHTASKS` that start the task the installer registers
/// at its elevated install, which deploys the package of the release the
/// manifest names.
#[cfg(target_os = "windows")]
pub(super) const RUN: [&str; 3] = ["/Run", "/TN", "DataPond-Update"];

/// The arguments of `SCHTASKS` ahead of the file of the definition of the
/// task that starts the packaged controller again after it crashes, which
/// replaces the task of that name.
#[cfg(target_os = "windows")]
pub(super) const RESTART: [&str; 5] =
    ["/Create", "/F", "/TN", "DataPond-Restart", "/XML"];

/// The file in the temporary directory that holds the definition of the task
/// of `RESTART` until `SCHTASKS` registers it.
#[cfg(target_os = "windows")]
pub(super) const RESTART_FILE: &str = "DataPond-Restart.xml";

/// The definition of the task of `RESTART` in three parts, ahead of the
/// target of the shell, after it and at the end: a hidden task of the
/// account that registers it, at its least run level, which the
/// `Application Error` event 1000 of the packaged image fires 30 s later and
/// which starts the application of the package through the shell, as the
/// installer starts it after a deployment; in UTF-16 behind its byte order
/// mark.
#[cfg(any(target_os = "windows", test))]
pub(super) const RESTART_DEFINITION: [&str; 3] = [
    "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task \
     version=\"1.4\" \
     xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\
     <Triggers><EventTrigger><Enabled>true</Enabled><Subscription>\
     &lt;QueryList&gt;&lt;Query Id=\"0\" Path=\"Application\"&gt;&lt;\
     Select Path=\"Application\"&gt;*[System[Provider[@Name='Application \
     Error'] and (EventID=1000)]] and *[EventData[Data=\
     'wasm-direct-controller.exe']]&lt;/Select&gt;&lt;/Query&gt;&lt;\
     /QueryList&gt;</Subscription><Delay>PT30S</Delay></EventTrigger>\
     </Triggers><Principals><Principal id=\"Controller\"><LogonType>\
     InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel>\
     </Principal></Principals><Settings><MultipleInstancesPolicy>\
     IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>\
     false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false\
     </StopIfGoingOnBatteries><Enabled>true</Enabled><Hidden>true\
     </Hidden><ExecutionTimeLimit>PT5M</ExecutionTimeLimit></Settings>\
     <Actions Context=\"Controller\"><Exec><Command>\
     C:\\Windows\\explorer.exe</Command><Arguments>shell:AppsFolder\\",
    "!DataPond",
    "</Arguments></Exec></Actions></Task>",
];

/// The program that starts the package manager in a transient unit of the
/// system manager, outside the unit of the controller.
#[cfg(target_os = "linux")]
pub(super) const RUNNER: &str = "/usr/bin/systemd-run";

/// The wait of the update owner before it reads the manifest again after a
/// read that failed, the network of a controller that just started among
/// its causes (DataPond-ARM, 19:29:34Z: unexpected end of file), in place of
/// a whole period: 60 s.
pub(super) const RETRY: Duration = Duration::from_secs(60);

/// The status `builtins::process::status` of wasm-direct-core answers while
/// its process runs.
pub(super) const RUNNING: i32 = -1;

/// The scheme of the URL of a release.
pub(super) const SCHEME: &str = "https://";

/// The program of Windows that starts a task of the task scheduler.
#[cfg(target_os = "windows")]
pub(super) const SCHTASKS: &str = r"C:\Windows\System32\schtasks.exe";

/// The separator of the parts of a path of Windows, ahead of the image of the
/// executable.
#[cfg(target_os = "windows")]
pub(super) const SEPARATOR: u8 = b'\\';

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

/// The milliseconds of the eDMA process wait on `SCHTASKS` `RUN`: 120 s, the
/// longest single wait that ends with its process (ladder 451), past the
/// more than 30 s `RUN` takes in DataPond-ARM (release 455).
#[cfg(target_os = "windows")]
pub(super) const STARTED: u32 = 120_000;

/// The file of procfs that holds the status fields of a process, the process
/// ID of its parent past its state (proc_pid_stat(5)).
#[cfg(target_os = "linux")]
pub(super) const STAT: &str = "stat";

/// The path of the stop of the controller on its local HTTP owner.
pub(super) const STOP: &str = "/v1/stop";

/// The query of the stop that names the id of the process of the successor,
/// where the VPN owner of the controller before copies the handles it hands,
/// and, from an engine alone, that the successor takes a device left open in
/// its process: a successor in a process of its own asks none, since the
/// engine 533c of release 535 moves its device into a successor that asks
/// one and that successor takes zero completions of its reads (DataPond-VM,
/// 11:46:54Z), while without the ask it closes the device and the successor
/// opens it anew.
#[cfg(all(feature = "vpn", target_os = "windows"))]
pub(super) const PROCESS: &str = cfg_select! {
    feature = "engine" => "?kept=true&process=",
    _ => "?process=",
};

/// The Unix socket of the takeover daemon of the package
/// (`deploy/controller/macos/takeover.plist`), at whose connection launchd
/// starts the launch daemon of the controller in the system domain.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const TAKEOVER: &str = "/var/run/data-pond.sock";

/// The program of Windows that ends the processes its filters name.
#[cfg(target_os = "windows")]
pub(super) const TASKKILL: &str = r"C:\Windows\System32\taskkill.exe";

/// The directory of procfs that holds one directory per thread of the
/// calling process, each with the file `CHILDREN` (proc_pid_task(5)).
#[cfg(target_os = "linux")]
pub(super) const TASKS: &str = "/proc/self/task";

/// The status of a download the release deployment answers with the place
/// of its blob (RFC 9110 clause 15.4.8).
pub(super) const TEMPORARY_REDIRECT: u16 = 307;

/// The switches of `RUNNER`: the unit leaves at its end, its own output
/// stays quiet, and the package manager runs with the environment of
/// install.sh.
#[cfg(target_os = "linux")]
pub(super) const TRANSIENT: [&str; 4] = [
    "--collect",
    "--quiet",
    "--setenv=DEBIAN_FRONTEND=noninteractive",
    "--setenv=NEEDRESTART_SUSPEND=1",
];

/// The switch of the menu bar, `--tray`, which the release in the session
/// of the console user takes.
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const TRAY: &str = "tray";

/// The program that `LAUNCHCTL` `ASUSER` runs for a hand that a controller
/// with `TRAY` takes: it ends 0 inside the gui domain of a live session and
/// leaves the controller as the one of that session (true(1)).
#[cfg(all(feature = "http", feature = "tray", target_os = "macos"))]
pub(super) const TRUE: &str = "/usr/bin/true";

/// The status of `PKILL` that matched zero processes (pkill(1)).
#[cfg(target_os = "macos")]
pub(super) const UNMATCHED: i32 = 1;

/// The status of a held request that ended with no new release.
pub(super) const NO_CONTENT: u16 = 204;

/// The path of the request that the front of the releases holds until a new
/// release stands in its manifest: a front that does not know it answers
/// another status, and the owner then waits a whole period.
pub(super) const WATCH: &str = "/downloads/release-wait";
