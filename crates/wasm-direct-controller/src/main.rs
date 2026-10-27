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
    #[command(subcommand)]
    command: Option<Command>,
}

#[cfg(feature = "host")]
#[derive(Subcommand)]
enum Command {
    Daemon,
    // 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
    // 있어야 한다."
    #[cfg(all(windows, feature = "lifecycle"))]
    #[command(hide = true)]
    Activate,
    #[cfg(all(windows, feature = "lifecycle"))]
    #[command(hide = true)]
    PackageInstall {
        #[arg(long)]
        path: String,
        #[arg(long)]
        allow_unsigned: bool,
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
    if options.subsystems.is_empty() {
        let resident = match &options.command {
            None | Some(Command::Daemon) => true,
            #[cfg(all(windows, feature = "lifecycle"))]
            Some(Command::Activate) => true,
            _ => false,
        };
        if resident {
            return options.runtime.try_block_on(core::future::pending());
        }
    }
    // 교시: "Clap CLI 명령인자(환경변수도 지원) 로 명시적으로 특정
    // 서브시스템만 활성화하는 방식"
    #[cfg(feature = "desktop")]
    if options.subsystems.contains(&Subsystem::Desktop) {
        wasm_direct_controller::desktop::configure_environment()?;
    }
    // 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이
    // 없게 하라."
    #[cfg(windows)]
    let _host = platform::Host::open()?;
    run(options)
}

#[cfg(feature = "host")]
fn run(options: Options) -> Result<()> {
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
    // 환경에서는 트레이 아이콘을 가져야 한다."
    // Startup and app activation reach the resident before any log owner or
    // subsystem starts in this process.
    #[cfg(all(windows, feature = "lifecycle"))]
    let active = if matches!(
        options.command,
        None | Some(Command::Daemon | Command::Activate)
    ) {
        options
            .runtime
            .clone()
            .try_block_on(platform::activation::running(options.listen))?
    } else {
        false
    };
    #[cfg(all(windows, feature = "lifecycle"))]
    if active && !matches!(options.command, Some(Command::Activate)) {
        return Ok(());
    }
    #[cfg(all(windows, feature = "lifecycle"))]
    if let Some(Command::PackageInstall {
        path,
        allow_unsigned,
    }) = &options.command
    {
        return options
            .runtime
            .try_block_on(platform::package::install(path, *allow_unsigned));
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
        #[cfg(all(windows, feature = "inventory"))]
        probes: None,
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
        config_path: platform::native_path(&config)?,
        preferences: None,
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

    let command = options.command.unwrap_or(Command::Daemon);
    // 교시: "콘솔은 stateless frontend 일 뿐이다."
    // The packaged app opens the same console as its tray. Its startup task
    // uses Daemon, so signing in keeps the desktop quiet.
    #[cfg(all(windows, feature = "lifecycle"))]
    let command = if matches!(command, Command::Activate) {
        options.runtime.clone().try_block_on(platform::open(
            &settings,
            &settings.config.console_origin,
        ))?;
        if active {
            return Ok(());
        }
        Command::Daemon
    } else {
        command
    };
    match command {
        Command::Login => options.runtime.try_block_on(platform::open(
            &settings,
            &settings.config.console_origin,
        )),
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
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
            // 환경에서는 트레이 아이콘을 가져야 한다."
            wasm_direct_controller::run(options.runtime, settings)
        }
        #[cfg(feature = "modec")]
        Command::Modec { .. } => unreachable!(),
        #[cfg(all(windows, feature = "lifecycle"))]
        Command::Activate | Command::PackageInstall { .. } => unreachable!(),
        #[cfg(feature = "lifecycle")]
        Command::StoreImport { .. } | Command::StoreCollect { .. } => {
            unreachable!()
        }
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
