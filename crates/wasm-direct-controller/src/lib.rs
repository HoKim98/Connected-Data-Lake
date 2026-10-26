//! Resident host controller. All network and file transfers use core eDMA.
#![cfg(feature = "host")]
#![cfg_attr(all(windows, target_env = "msvc"), feature(link_arg_attribute))]

extern crate alloc;
#[cfg(target_abi = "polyasm")]
compile_error!("wasm-direct-controller is a host service");

#[cfg(feature = "desktop")]
pub mod clipboard;
pub mod configuration;
pub mod consts;
pub mod daemon;
#[cfg(feature = "desktop")]
pub mod desktop;
#[cfg(feature = "inventory")]
pub mod discovery;
pub mod driver;
#[cfg(all(windows, feature = "lifecycle"))]
pub mod engine;
#[cfg(any(feature = "filesystem", feature = "desktop"))]
pub mod files;
#[cfg(feature = "filesystem")]
pub mod filesystem;
mod http;
pub mod ledger;
#[cfg(feature = "modec")]
pub mod modec;
#[cfg(any(feature = "filesystem", feature = "desktop", feature = "inventory"))]
pub mod mount;
mod peer;
pub mod platform;
pub mod relay;
pub mod shutdown;
mod subsystems;
pub mod telemetry;
mod time;
pub mod tool;
#[cfg(all(windows, feature = "lifecycle"))]
mod update;
#[cfg(feature = "vpn")]
mod vpn;
mod workspace;

use std::path::PathBuf;
pub use subsystems::{Subsystem, Subsystems};
use wasm_direct_console::Config;
use wasm_direct_core::{RuntimeBuilder, result::Result};

#[derive(Clone)]
pub struct Settings {
    pub diagnostics: Option<platform::Diagnostics>,
    pub logging: platform::DiagnosticOptions,
    #[cfg(feature = "desktop")]
    pub clipboard: Option<clipboard::Owner>,
    #[cfg(any(feature = "filesystem", feature = "desktop"))]
    pub file_roots: Option<files::Roots>,
    pub subsystems: Subsystems,
    pub environment: platform::Environment,
    pub config: Config,
    pub state: PathBuf,
    pub listen: std::net::SocketAddr,
    pub share_roots: Vec<PathBuf>,
    pub rescan_secs: u64,
    pub update_secs: u64,
    pub shutdown: shutdown::Signal,
    pub filesystem: wasm_direct_fs::Filesystem,
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        self.config.validate()?;
        self.logging.validate()?;
        // 교시: "컨트롤러는 모든 권한을 무제한으로 여므로, 권한 제어나
        // 접근 제한 기능이 존재하면 안 된다."
        Ok(())
    }

    pub fn tools(&self) -> tool::Tools {
        tool::Tools {
            dirs: tool::default_dirs(self.environment.path.as_deref()),
            scratch: self
                .state
                .join(consts::PROC)
                .to_string_lossy()
                .into_owned(),
            poll_ms: consts::TOOL_POLL_MILLISECONDS,
        }
    }
}

pub fn run(runtime: RuntimeBuilder, settings: Settings) -> Result<()> {
    resident(runtime, settings, false, None)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub fn resident(
    runtime: RuntimeBuilder,
    mut settings: Settings,
    tray: bool,
    service: Option<alloc::string::String>,
) -> Result<()> {
    if settings.subsystems.is_empty() {
        return runtime.try_block_on(core::future::pending());
    }
    settings.validate()?;
    runtime.clone().try_block_on(async move {
        let (shutdown, shutdown_work) = settings.shutdown.attach().await?;
        settings.shutdown = shutdown.clone();
        let (diagnostics, diagnostic_work) = platform::Diagnostics::open(
            &platform::native_path(&settings.state)?,
            settings.logging.clone(),
        )
        .await?;
        settings.diagnostics = Some(diagnostics.clone());
        #[cfg(unix)]
        platform::install_stop_handler(&settings)?;
        let answer = async {
            #[cfg(all(windows, feature = "lifecycle"))]
            let control = service
                .as_deref()
                .map(|name| {
                    platform::service::Control::open(name, shutdown.clone())
                })
                .transpose()?;
            let owned = settings.clone();
            let service_shutdown = shutdown.clone();
            let task = wasm_direct_core::future::spawn_local(async move {
                let result = daemon::serve(owned, runtime).await;
                let signaled = service_shutdown.request().await.map(|_| ());
                result.and(signaled)
            });
            #[cfg(all(windows, feature = "lifecycle"))]
            let result = if tray {
                let tray = async {
                    let result = platform::tray(&settings).await;
                    let signaled = shutdown.request().await.map(|_| ());
                    result.and(signaled)
                };
                let (service, tray) =
                    wasm_direct_core::futures::future::join(task, tray).await;
                service.and(tray)
            } else {
                task.await
            };
            #[cfg(not(all(windows, feature = "lifecycle")))]
            let result = {
                let _ = (tray, service);
                task.await
            };
            #[cfg(all(windows, feature = "lifecycle"))]
            let result = match control {
                Some(control) => {
                    let closed = control.close(&result);
                    result.and(closed)
                }
                None => result,
            };
            result
        }
        .await;
        let closed = shutdown.close().await;
        let joined = shutdown_work.await;
        let result = answer.and(closed).and(joined);
        if let Err(error) = &result {
            let _ = diagnostics
                .write(platform::DiagnosticLevel::Error, error)
                .await;
        }
        let closed = diagnostics.close().await;
        let joined = diagnostic_work.await;
        result.and(closed).and(joined)
    })
}
