#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(feature = "host")]
extern crate alloc;

#[cfg(feature = "host")]
use alloc::{string::String, vec::Vec};
#[cfg(feature = "host")]
use clap::{Parser, Subcommand};
#[cfg(feature = "host")]
use std::path::PathBuf;
#[cfg(feature = "host")]
use wasm_direct_controller::{
    Settings, Subsystem, Subsystems, configuration, consts, platform,
};
#[cfg(feature = "host")]
use wasm_direct_core::{RuntimeBuilder, error::ErrorKind, result::Result};

#[cfg(feature = "host")]
#[derive(Parser)]
#[command(about = "Native eDMA controller for the Polylogy dashboard")]
struct Options {
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[command(flatten)]
    environment: platform::Environment,
    // 교시: "Clap CLI+환경변수로 특정 subsystem만 명시 활성화"
    #[arg(long = "subsystem", env = consts::ENV_SUBSYSTEMS, value_delimiter = ',')]
    subsystems: Vec<Subsystem>,
    #[arg(long, env = consts::ENV_CONFIG)]
    config: Option<PathBuf>,
    #[arg(long, env = consts::ENV_STATE)]
    state: Option<PathBuf>,
    // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한 마운트여야 한다."
    #[arg(long, env = consts::ENV_LISTEN, default_value_t = platform::default_listen())]
    listen: core::net::SocketAddr,
    #[arg(long)]
    share_root: Vec<PathBuf>,
    #[arg(long, default_value_t = consts::RESCAN_SECONDS)]
    rescan_secs: u64,
    // 교시: "30초 단위로 버전을 확인하게 하는 등 빠른 무중단 롤아웃
    // 환경을 구축할 수 있다."
    #[arg(long, env = consts::ENV_UPDATE_SECONDS)]
    update_secs: Option<u64>,
    #[arg(long)]
    no_tray: bool,
    #[arg(long)]
    service: bool,
    // 교시: "상태 저장소, 설치 경로, 빌드 출력과 브라우저 프로필을 분리한다."
    #[cfg(windows)]
    #[arg(long, default_value = consts::NAME)]
    service_name: String,
    #[command(subcommand)]
    command: Option<Command>,
}

#[cfg(feature = "host")]
#[derive(Subcommand)]
enum Command {
    Daemon,
    #[cfg(all(windows, feature = "lifecycle"))]
    #[command(hide = true)]
    PackageSession,
    #[cfg(all(windows, feature = "lifecycle"))]
    #[command(hide = true)]
    Engine {
        #[arg(long)]
        parent: u32,
        #[arg(long)]
        ready: core::net::SocketAddr,
        #[arg(long)]
        diagnostics: core::net::SocketAddr,
    },
    /// Locate this Windows account's interactive desktop.
    #[cfg(windows)]
    #[command(hide = true)]
    #[cfg(feature = "desktop")]
    DesktopSession,
    /// Start the desktop worker in the bound Windows user session.
    #[cfg(windows)]
    #[command(hide = true)]
    #[cfg(feature = "desktop")]
    DesktopLaunch {
        #[arg(long)]
        binding: String,
    },
    /// Run capture, input and clipboard for one authenticated parent.
    #[cfg(windows)]
    #[command(hide = true)]
    #[cfg(feature = "desktop")]
    DesktopWorker {
        #[arg(long)]
        binding: String,
    },
    /// Run a modec command with its saved session binding on stdin.
    #[cfg(feature = "modec")]
    Modec {
        #[arg(value_parser = ["validate", "route", "acknowledge", "safe-server", "safe-server-inherited", "safe-tool", "retry", "events", "registry", "probe", "archive-codec", "files", "files-codec", "mail", "route-verify", "route-update", "route-report", "config-import", "config-export"])]
        work: String,
        #[arg(long, requires = "binding_file")]
        session_file: Option<String>,
        #[arg(long, requires = "session_file")]
        binding_file: Option<String>,
    },
    /// Read OS volume counters outside the resident filesystem service.
    #[command(hide = true)]
    #[cfg(feature = "inventory")]
    DiskSnapshot,
    /// Read Windows topology and storage outside the resident service.
    #[cfg(windows)]
    #[command(hide = true)]
    #[cfg(feature = "inventory")]
    InventorySnapshot,
    /// Inspect an OS mount outside the resident filesystem service.
    #[cfg(windows)]
    #[command(hide = true)]
    #[cfg(feature = "filesystem")]
    MountSnapshot {
        #[arg(long)]
        target: String,
    },
    /// Run one native desktop file export worker.
    #[cfg(any(target_os = "linux", windows))]
    #[command(hide = true)]
    #[cfg(feature = "desktop")]
    NativeDrag {
        #[arg(long)]
        root: String,
        #[arg(long)]
        request: String,
    },
    /// Open the configured console's existing Keycloak login.
    Login,
    /// Import host artifacts into a wasm-direct-fs root.
    #[cfg(feature = "lifecycle")]
    StoreImport {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Collect unreferenced objects using the filesystem retention policy.
    #[cfg(feature = "lifecycle")]
    StoreCollect {
        #[arg(long)]
        root: PathBuf,
    },
    /// Send an authenticated operation to the running host daemon.
    Hook {
        #[arg(long)]
        operation: String,
        #[arg(long, default_value = "{}")]
        body: String,
        #[arg(long, env = consts::ENV_TOKEN)]
        token: String,
    },
}

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다. std::env
// 사용을 원천금지한다."
#[cfg(feature = "host")]
fn default_state(environment: &platform::Environment) -> Result<PathBuf> {
    #[cfg(windows)]
    if let Some(package) = platform::package::Package::current()? {
        return Ok(PathBuf::from(package.state.to_string()));
    }
    #[cfg(windows)]
    let directory = environment.program_files.as_deref().map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let directory = environment
        .home
        .as_deref()
        .map(|home| PathBuf::from(home).join(consts::STATE_MACOS));
    #[cfg(not(any(windows, target_os = "macos")))]
    let directory = environment
        .state_home
        .as_deref()
        .map(PathBuf::from)
        .or_else(|| {
            environment
                .home
                .as_deref()
                .map(|home| PathBuf::from(home).join(consts::STATE_UNIX))
        });
    #[cfg(windows)]
    let name = consts::STATE_WINDOWS;
    #[cfg(not(windows))]
    let name = consts::NAME;
    Ok(directory.ok_or(ErrorKind::NotFound)?.join(name))
}

#[cfg(feature = "host")]
fn main() -> Result<()> {
    let options = Options::parse();
    // 교시: "선택 없으면 HTTP·인증·저장·조사까지 I/O 없이 대기"
    if options.subsystems.is_empty()
        && matches!(options.command, None | Some(Command::Daemon))
    {
        return options.runtime.try_block_on(core::future::pending());
    }
    // 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이
    // 없게 하라."
    #[cfg(windows)]
    let _host = platform::Host::open()?;
    #[cfg(all(windows, feature = "lifecycle"))]
    if options.service {
        return platform::service::dispatch(
            &options.service_name,
            service_entry,
        );
    }
    run(options)
}

// 교시: "애초에 모든 코드에 lock, mutex, rwlock, semaphore, 공유자원이나
// 이와 비슷한 것을 구현할 수 없다."
#[cfg(all(windows, feature = "lifecycle"))]
extern "system" fn service_entry(count: u32, arguments: *mut *mut u16) {
    // SAFETY: SCM owns the counted UTF-16 argument vector for this callback.
    let arguments = unsafe {
        windows_service::service_dispatcher::parse_service_arguments(
            count, arguments,
        )
    };
    if let Some(name) = arguments.first() {
        let _ = service_main(name.to_string_lossy().into_owned());
    }
}

#[cfg(all(windows, feature = "lifecycle"))]
pub(crate) fn service_main(name: String) -> Result<()> {
    let mut options = Options::parse();
    options.no_tray = true;
    options.service = false;
    run_with_service(options, Some(name))
}

#[cfg(feature = "host")]
fn run(options: Options) -> Result<()> {
    run_with_service(options, None)
}

#[cfg(feature = "host")]
fn run_with_service(options: Options, service: Option<String>) -> Result<()> {
    #[cfg(all(windows, feature = "lifecycle"))]
    if matches!(&options.command, Some(Command::PackageSession)) {
        return options.runtime.try_block_on(platform::package::session());
    }
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(Command::Engine {
        parent,
        ready,
        diagnostics,
    }) = &options.command
    {
        return options.runtime.try_block_on(
            wasm_direct_controller::engine::run(*parent, *ready, *diagnostics),
        );
    }
    #[cfg(windows)]
    #[cfg(feature = "desktop")]
    if matches!(&options.command, Some(Command::DesktopSession)) {
        return options
            .runtime
            .try_block_on(wasm_direct_controller::desktop::session::locate());
    }
    #[cfg(windows)]
    #[cfg(feature = "desktop")]
    if let Some(Command::DesktopLaunch { binding }) = &options.command {
        return options.runtime.try_block_on(
            wasm_direct_controller::desktop::session::launch(binding),
        );
    }
    #[cfg(windows)]
    #[cfg(feature = "desktop")]
    if let Some(Command::DesktopWorker { binding }) = &options.command {
        return options.runtime.try_block_on(
            wasm_direct_controller::desktop::session::worker(binding),
        );
    }
    #[cfg(feature = "modec")]
    if let Some(Command::Modec {
        work,
        session_file,
        binding_file,
    }) = &options.command
    {
        return options.runtime.try_block_on(modec::commands::run(
            work,
            session_file.as_deref().zip(binding_file.as_deref()),
        ));
    }
    #[cfg(windows)]
    #[cfg(feature = "filesystem")]
    if let Some(Command::MountSnapshot { target }) = &options.command {
        return options.runtime.try_block_on(async {
            let mounted = wasm_direct_controller::mount::snapshot(target)?;
            let bytes = if mounted {
                &b"true\n"[..]
            } else {
                &b"false\n"[..]
            };
            wasm_direct_core::builtins::pipe::write(
                bytes,
                1,
                bytes.len() as u64,
                false,
            )
            .await
            .map(|_| ())
        });
    }
    #[cfg(feature = "inventory")]
    if matches!(&options.command, Some(Command::DiskSnapshot)) {
        let mut bytes = serde_json::to_vec(
            &wasm_direct_controller::telemetry::disk_snapshot(),
        )?;
        bytes.push(b'\n');
        return options.runtime.try_block_on(async {
            wasm_direct_core::builtins::pipe::write(
                &bytes,
                1,
                bytes.len() as u64,
                false,
            )
            .await
            .map(|_| ())
        });
    }
    #[cfg(windows)]
    #[cfg(feature = "inventory")]
    if matches!(&options.command, Some(Command::InventorySnapshot)) {
        let mut bytes = serde_json::to_vec(
            &wasm_direct_controller::discovery::snapshot()?,
        )?;
        bytes.push(b'\n');
        return options.runtime.try_block_on(async {
            wasm_direct_core::builtins::pipe::write(
                &bytes,
                1,
                bytes.len() as u64,
                false,
            )
            .await
            .map(|_| ())
        });
    }
    #[cfg(any(target_os = "linux", windows))]
    #[cfg(feature = "desktop")]
    if let Some(Command::NativeDrag { root, request }) = &options.command {
        return options.runtime.try_block_on(
            wasm_direct_controller::desktop::drag_files(
                root.clone().leak(),
                request,
            ),
        );
    }
    #[cfg(feature = "lifecycle")]
    if let Some(Command::StoreCollect { root }) = &options.command {
        let root = root.to_string_lossy().replace('\\', "/").leak();
        return options.runtime.try_block_on(async {
            let fs = wasm_direct_fs::Filesystem::new(root);
            let result = fs.collect().await?;
            fs.flush().await?;
            let mut bytes = serde_json::to_vec(&result)?;
            bytes.push(b'\n');
            wasm_direct_core::builtins::pipe::write(
                &bytes,
                1,
                bytes.len() as u64,
                false,
            )
            .await
            .map(|_| ())
        });
    }
    #[cfg(feature = "lifecycle")]
    if let Some(Command::StoreImport { root, source, name }) = &options.command
    {
        let root = root.to_string_lossy().replace('\\', "/").leak();
        return options.runtime.try_block_on(async {
            let fs = wasm_direct_fs::Filesystem::new(root);
            fs.import(&source.to_string_lossy(), name, &[], false)
                .await?;
            fs.flush().await
        });
    }
    let state = match options.state {
        Some(state) => state,
        None => default_state(&options.environment)?,
    };
    let config = options.config.unwrap_or_else(|| state.join(consts::CONFIG));
    let loaded = options
        .runtime
        .clone()
        .try_block_on(configuration::load(&platform::native_path(&config)?))?;
    let settings = Settings {
        #[cfg(feature = "desktop")]
        clipboard: None,
        #[cfg(any(feature = "filesystem", feature = "desktop"))]
        file_roots: None,
        subsystems: Subsystems::new(options.subsystems),
        environment: options.environment,
        filesystem: wasm_direct_fs::Filesystem::new(
            state
                .join(consts::DATA)
                .to_string_lossy()
                .replace('\\', "/")
                .leak(),
        ),
        config: loaded.config,
        state,
        listen: options.listen,
        share_roots: options.share_root,
        rescan_secs: options.rescan_secs,
        update_secs: options.update_secs.unwrap_or(loaded.update_secs),
        logging: loaded.logging,
        diagnostics: None,
        shutdown: wasm_direct_controller::shutdown::Signal::default(),
    };
    settings.validate()?;

    match options.command.unwrap_or(Command::Daemon) {
        Command::Login => platform::open(&settings.config.console_origin),
        Command::Hook {
            operation,
            body,
            token,
        } => options.runtime.try_block_on(async {
            let mut client =
                wasm_direct_http::HttpClient::connect(settings.listen).await?;
            let path = format!("/v1/{operation}");
            let authorization = format!("Bearer {token}");
            let host = settings.listen.to_string();
            let mut request = client.post(&path);
            request.header("Host", &host)?;
            request.header("Authorization", &authorization)?;
            request.header("Content-Type", "application/json")?;
            let response =
                request.body(body.as_bytes()).await?.response().await?;
            let code = response.status();
            let bytes = response.body().await?;
            client.close().await?;
            if code != 200 {
                return Err(ErrorKind::Other.into());
            }
            wasm_direct_core::builtins::pipe::write(
                &bytes,
                1,
                bytes.len() as u64,
                false,
            )
            .await?;
            Ok(())
        }),
        Command::Daemon => {
            // 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는
            // 일이 없게 하라."
            #[cfg(windows)]
            platform::logs(&settings.state.to_string_lossy())?;
            #[cfg(windows)]
            {
                let tray = settings.subsystems.lifecycle()
                    && !options.no_tray
                    && platform::desktop(&settings.environment);
                wasm_direct_controller::resident(
                    options.runtime,
                    settings,
                    tray,
                    service,
                )
            }
            #[cfg(not(windows))]
            {
                let _ = service;
                #[cfg(feature = "lifecycle")]
                if settings.subsystems.lifecycle()
                    && !options.no_tray
                    && platform::desktop(&settings.environment)
                {
                    let service = settings.clone();
                    let runtime = options.runtime;
                    let thread = std::thread::spawn(move || {
                        let answer = wasm_direct_controller::run(
                            runtime,
                            service.clone(),
                        );
                        service
                            .shutdown
                            .store(true, std::sync::atomic::Ordering::Release);
                        answer
                    });
                    let tray = platform::tray(&settings);
                    settings
                        .shutdown
                        .store(true, std::sync::atomic::Ordering::Release);
                    let service =
                        thread.join().map_err(|_| ErrorKind::Other)?;
                    tray?;
                    return service;
                }
                wasm_direct_controller::run(options.runtime, settings)
            }
        }
        #[cfg(feature = "modec")]
        Command::Modec { .. } => unreachable!(),
        #[cfg(all(windows, feature = "lifecycle"))]
        Command::Engine { .. } => unreachable!(),
        #[cfg(all(windows, feature = "lifecycle"))]
        Command::PackageSession => unreachable!(),
        #[cfg(feature = "lifecycle")]
        Command::StoreImport { .. } | Command::StoreCollect { .. } => {
            unreachable!()
        }
        #[cfg(feature = "inventory")]
        Command::DiskSnapshot => unreachable!(),
        #[cfg(all(feature = "desktop", any(target_os = "linux", windows)))]
        Command::NativeDrag { .. } => unreachable!(),
        #[cfg(all(windows, feature = "filesystem"))]
        Command::MountSnapshot { .. } => unreachable!(),
        #[cfg(all(windows, feature = "inventory"))]
        Command::InventorySnapshot => unreachable!(),
        #[cfg(all(windows, feature = "desktop"))]
        Command::DesktopSession
        | Command::DesktopLaunch { .. }
        | Command::DesktopWorker { .. } => unreachable!(),
    }
}

// 교시: "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
#[cfg(not(feature = "host"))]
fn main() -> wasm_direct_core::result::Result<()> {
    use clap::Parser;
    #[derive(Parser)]
    struct Options {
        #[command(flatten)]
        runtime: wasm_direct_core::RuntimeBuilder,
    }
    Options::parse()
        .runtime
        .try_block_on(core::future::pending())
}
