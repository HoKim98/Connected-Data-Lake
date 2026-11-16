//! Resident host controller. All network and file transfers use core eDMA.
#![cfg(feature = "host")]
#![cfg_attr(all(windows, target_env = "msvc"), feature(link_arg_attribute))]

extern crate alloc;
#[cfg(target_abi = "polyasm")]
compile_error!("wasm-direct-controller is a host service");

#[cfg(feature = "desktop")]
pub mod clipboard;
// 교시: "써드파티 계정 관리 시스템을 도입하고 기본으로 한다."
#[cfg(feature = "accounts")]
mod accounts;
pub mod configuration;
pub mod consts;
pub mod daemon;
#[cfg(feature = "desktop")]
pub mod desktop;
#[cfg(feature = "inventory")]
pub mod discovery;
pub mod driver;
#[cfg(feature = "lifecycle")]
pub mod engine;
#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub mod files;
#[cfg(feature = "filesystem")]
pub mod filesystem;
mod http;
#[cfg(all(
    windows,
    feature = "lifecycle",
    any(feature = "filesystem", feature = "desktop")
))]
pub mod implementation;
pub mod ledger;
#[cfg(feature = "modec")]
pub mod modec;
#[cfg(any(feature = "filesystem", feature = "desktop", feature = "inventory"))]
pub mod mount;
mod peer;
pub mod platform;
pub mod process;
pub mod relay;
// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
#[cfg(all(any(target_os = "linux", windows), feature = "routing"))]
mod routing;
pub mod shutdown;
mod subsystems;
mod task;
pub mod telemetry;
mod time;
pub mod tool;
#[cfg(feature = "lifecycle")]
mod update;
#[cfg(feature = "vpn")]
mod vpn;
mod workspace;

pub use subsystems::{Subsystem, Subsystems};
use wasm_direct_console::Config;
use wasm_direct_core::{RuntimeBuilder, path::PathBuf, result::Result};

#[derive(Clone)]
pub struct Settings {
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    #[cfg(all(
        windows,
        feature = "lifecycle",
        any(feature = "filesystem", feature = "desktop")
    ))]
    pub native: Option<implementation::Native>,
    pub processes: process::Processes,
    #[cfg(any(
        feature = "inventory",
        all(
            target_os = "linux",
            any(feature = "filesystem", feature = "desktop")
        )
    ))]
    pub probes: Option<tool::Probes>,
    pub diagnostics: Option<platform::Diagnostics>,
    pub logging: platform::DiagnosticOptions,
    #[cfg(feature = "desktop")]
    pub clipboard: Option<clipboard::Owner>,
    #[cfg(any(feature = "filesystem", feature = "desktop"))]
    pub file_roots: Option<files::Roots>,
    pub subsystems: Subsystems,
    pub environment: platform::Environment,
    pub config: Config,
    pub config_path: wasm_direct_core::path::PathBuf,
    pub preferences: Option<configuration::Owner>,
    pub state: PathBuf,
    pub listen: core::net::SocketAddr,
    pub share_roots: Vec<PathBuf>,
    pub rescan_secs: u64,
    pub update_secs: u64,
    pub shutdown: shutdown::Signal,
    pub filesystem: wasm_direct_fs::Filesystem,
}

impl Settings {
    pub fn check(&self) -> Result<()> {
        self.config.validate()?;
        self.logging.check()?;
        // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나
        // 접근 제한 기능이 존재하면 안 된다."
        Ok(())
    }

    pub fn tools(&self) -> tool::Tools {
        tool::Tools {
            #[cfg(windows)]
            processes: self.processes.clone(),
            #[cfg(any(
                feature = "inventory",
                all(
                    target_os = "linux",
                    any(feature = "filesystem", feature = "desktop")
                )
            ))]
            probes: self.probes.clone(),
            dirs: tool::default_dirs(self.environment.path.as_deref()),
            // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은
            // 로그 파일밖에 없어야 한다."
            // Windows child output uses eDMA pipes. Its working directory
            // is the existing application data store.
            scratch: cfg_select! {
                windows => self.state.to_string(),
                _ => self.state.join(consts::PROC).to_string(),
            },
            poll_ms: consts::TOOL_POLL_MILLISECONDS,
        }
    }
}

pub fn run(runtime: RuntimeBuilder, settings: Settings) -> Result<()> {
    resident(runtime, settings)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub fn resident(runtime: RuntimeBuilder, settings: Settings) -> Result<()> {
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
    // Keep resident owners in one heap-pinned future through shutdown.
    runtime.clone().try_block_on(alloc::boxed::Box::pin(serve(
        runtime,
        settings,
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        None,
        #[cfg(all(
            any(windows, target_os = "linux", target_os = "macos"),
            feature = "lifecycle"
        ))]
        None,
    )))
}

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
// The caller keeps configuration I/O and subsystem owners in one runtime.
pub async fn serve(
    runtime: RuntimeBuilder,
    mut settings: Settings,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    listener: Option<platform::activation::Activation>,
    #[cfg(all(
        any(windows, target_os = "linux", target_os = "macos"),
        feature = "lifecycle"
    ))]
    adoption: Option<String>,
) -> Result<()> {
    if settings.subsystems.is_empty() {
        return core::future::pending().await;
    }
    settings.check()?;
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
    // Library callers acquire the same listener before creating owners.
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let listener = match listener {
        Some(listener) => listener,
        None => match platform::activation::bind(settings.listen).await? {
            Some(listener) => listener,
            None => return Ok(()),
        },
    };
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    let platform::activation::Activation {
        #[cfg(any(windows, target_os = "linux"))]
        listener,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        owner,
    } = listener;
    let result = {
        let (shutdown, shutdown_work) = settings.shutdown.attach().await?;
        settings.shutdown = shutdown.clone();
        #[cfg(windows)]
        configuration::initialize(&settings.config_path).await?;
        configuration::identity(&settings.config_path).await?;
        let (preferences, preferences_work) =
            configuration::Owner::open(settings.config_path.clone()).await?;
        settings.preferences = Some(preferences.clone());
        let (diagnostics, diagnostic_work) = platform::Diagnostics::open(
            &platform::native_path(&settings.state)?,
            settings.logging.clone(),
        )
        .await?;
        settings.diagnostics = Some(diagnostics.clone());
        // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
        // 로그 파일은 하나 뿐이다."
        #[cfg(windows)]
        settings
            .processes
            .set_diagnostics(settings.diagnostics.clone());
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
        // 환경에서는 트레이 아이콘을 가져야 한다."
        // The process owns one release queue for its API and tray workers.
        #[cfg(feature = "lifecycle")]
        let (updates, updates_work) = if settings.subsystems.lifecycle() {
            let (updates, work) = task::initialize(
                settings.diagnostics.as_ref(),
                update::Updates::open(
                    &settings,
                    #[cfg(windows)]
                    &runtime,
                ),
            )
            .await?;
            (Some(updates), Some(work))
        } else {
            (None, None)
        };
        cfg_select! {
            all(windows, feature = "lifecycle") => {
                settings.processes.follow(updates.clone());
            }
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // The Linux interrupt owner starts its own stop signal handler.
            target_os = "macos" => {
                platform::install_stop_handler(&settings.shutdown)?;
            }
            _ => {}
        }
        // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
        // 서브시스템이기도 하다."
        #[cfg(any(
            feature = "inventory",
            all(
                target_os = "linux",
                any(feature = "filesystem", feature = "desktop")
            )
        ))]
        let probes = if settings.subsystems.inventory()
            || settings.subsystems.routing()
            || (cfg!(target_os = "linux")
                && (settings.subsystems.filesystem()
                    || settings.subsystems.desktop()))
        {
            let (probes, workers) = task::initialize(
                settings.diagnostics.as_ref(),
                tool::Probes::open(runtime.clone()),
            )
            .await?;
            settings.probes = Some(probes.clone());
            Some((probes, workers))
        } else {
            None
        };
        let answer = async {
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
            // 환경에서는 트레이 아이콘을 가져야 한다."
            cfg_select! {
                all(windows, feature = "lifecycle") => {
                    let tray = {
                        let owned = settings.clone();
                        let stopped = shutdown.clone();
                        let updates = updates.clone();
                        let runtime = runtime.clone();
                        task::run(async move {
                            let result =
                                platform::tray::run(owned, runtime, updates).await;
                            let closed = stopped.request().await.map(|_| ());
                            result.and(closed)
                        })
                    };
                }
                all(target_os = "linux", feature = "desktop") => {
                    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
                    // 환경에서는 트레이 아이콘을 가져야 한다."
                    let tray = {
                        let owned = settings.clone();
                        let runtime = runtime.clone();
                        task::run(async move {
                            let seat = owned.environment.x11().await;
                            if !owned.subsystems.desktop()
                                || (seat.ok().flatten().is_none()
                                    && owned.environment.wayland_display.is_none())
                            {
                                return Ok(());
                            }
                            let stopped = owned.shutdown.clone();
                            let result =
                                platform::tray_linux::run(owned, runtime).await;
                            let closed = stopped.request().await.map(|_| ());
                            result.and(closed)
                        })
                    };
                }
                all(target_os = "macos", feature = "desktop") => {
                    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
                    // 환경에서는 트레이 아이콘을 가져야 한다."
                    let tray = {
                        let owned = settings.clone();
                        let runtime = runtime.clone();
                        task::run(async move {
                            if !owned.subsystems.desktop() {
                                return Ok(());
                            }
                            let stopped = owned.shutdown.clone();
                            let result =
                                platform::tray_macos::run(owned, runtime).await;
                            let closed = stopped.request().await.map(|_| ());
                            result.and(closed)
                        })
                    };
                }
                _ => {}
            }
            let owned = settings.clone();
            let service_shutdown = shutdown.clone();
            let startup_diagnostics = diagnostics.clone();
            #[cfg(feature = "lifecycle")]
            let current = updates.clone();
            let task = task::run(async move {
                // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를
                // 가지는 서브시스템이기도 하다."
                // Construct the service in its owning task. The submission
                // and resident futures retain its pinned allocation only.
                let result = alloc::boxed::Box::pin(daemon::serve(
                    owned,
                    runtime,
                    #[cfg(any(windows, target_os = "linux"))]
                    listener,
                    #[cfg(feature = "lifecycle")]
                    current,
                    #[cfg(all(
                        any(windows, target_os = "linux", target_os = "macos"),
                        feature = "lifecycle"
                    ))]
                    adoption,
                ))
                .await;
                // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                if let Err(error) = &result {
                    let _ = startup_diagnostics
                        .write(
                            platform::DiagnosticLevel::Error,
                            format_args!("Data Pond controller: {error}"),
                        )
                        .await;
                }
                let signaled = service_shutdown.request().await.map(|_| ());
                result.and(signaled)
            });
            let result = cfg_select! {
                any(
                    all(windows, feature = "lifecycle"),
                    all(
                        any(target_os = "linux", target_os = "macos"),
                        feature = "desktop"
                    )
                ) => {{
                    let (controller, tray) =
                        wasm_direct_core::futures::join!(task, tray);
                    controller.and(tray)
                }}
                _ => task.await,
            };
            result
        };
        // 교시: "탐색기에서 꺼내기 작동 되지도 않네?"
        // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
        // 순서대로 두어야 한다."
        // The deadline covers the resident tasks, release owner and engine
        // generations that end after a requested stop.
        #[cfg(any(all(feature = "host", unix), windows))]
        let deadline = task::initialize(
            settings.diagnostics.as_ref(),
            shutdown::Deadline::open(&shutdown, diagnostics.clone(), &settings),
        )
        .await?;
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        // The interrupt owner turns a Unix stop signal into the stop request.
        #[cfg(all(unix, not(target_os = "macos")))]
        let interrupt = task::initialize(
            settings.diagnostics.as_ref(),
            shutdown::Interrupt::open(&shutdown),
        )
        .await?;
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        // Every close after the resident tasks names itself in the trace and
        // reaches the shutdown owner, so the stop deadline names its stage.
        macro_rules! closed {
            ($stage:literal) => {{
                #[cfg(any(all(feature = "host", unix), windows))]
                shutdown.reach($stage).await;
                #[cfg(feature = "lifecycle-trace")]
                {
                    let bytes =
                        concat!("controller close: ", $stage, "\n").as_bytes();
                    let _ = wasm_direct_core::builtins::pipe::write(
                        bytes,
                        2,
                        bytes.len() as u64,
                        false,
                    )
                    .await;
                }
            }};
        }
        let answer = answer.await;
        closed!("resident tasks joined");
        #[cfg(feature = "lifecycle")]
        let answer = match (updates, updates_work) {
            (Some(updates), Some(work)) => {
                let closed = updates.close().await;
                closed!("release owner closed");
                let joined = work.busy_join().await;
                closed!("release owner joined");
                answer.and(closed).and(joined)
            }
            _ => answer,
        };
        #[cfg(any(
            feature = "inventory",
            all(
                target_os = "linux",
                any(feature = "filesystem", feature = "desktop")
            )
        ))]
        let answer = match probes {
            Some((probes, workers)) => {
                let closed = probes.close().await;
                let joined = workers.busy_join().await;
                answer.and(closed).and(joined)
            }
            None => answer,
        };
        closed!("probes closed");
        #[cfg(any(all(feature = "host", unix), windows))]
        let answer = answer.and(deadline.close().await);
        closed!("deadline closed");
        #[cfg(all(unix, not(target_os = "macos")))]
        let answer = answer.and(interrupt.close().await);
        let closed = shutdown.close().await;
        let joined = shutdown_work.busy_join().await;
        let result = answer.and(closed).and(joined);
        let closed = preferences.close().await;
        let joined = preferences_work.busy_join().await;
        let result = result.and(closed).and(joined);
        if let Err(error) = &result {
            let _ = diagnostics
                .write(platform::DiagnosticLevel::Error, error)
                .await;
        }
        let closed = diagnostics.close().await;
        let joined = diagnostic_work.busy_join().await;
        result.and(closed).and(joined)
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let result = result.and(owner.close().await);
    result
}
