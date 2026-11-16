//! Process inputs are parsed once by Clap and passed to their owners.

use crate::consts;
use alloc::string::String;
use clap::Args;
use serde::{Deserialize, Serialize};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다. std::env
// 사용을 원천금지한다."
#[derive(Args, Clone, Debug, Default, Deserialize, Serialize)]
pub struct Environment {
    #[arg(long = "host-home", env = consts::ENV_HOME, hide = true)]
    pub home: Option<String>,
    #[arg(long = "host-state-home", env = consts::ENV_STATE_HOME, hide = true)]
    pub state_home: Option<String>,
    #[arg(long = "host-config-home", env = consts::ENV_CONFIG_HOME, hide = true)]
    pub config_home: Option<String>,
    #[arg(long = "host-path", env = consts::ENV_PATH, hide = true)]
    pub path: Option<String>,
    // 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고"
    #[cfg(windows)]
    #[arg(long = "host-temp", env = consts::ENV_TEMP, hide = true)]
    pub temporary: Option<String>,
    #[arg(long = "host-session", env = consts::ENV_SESSION, hide = true)]
    pub session: Option<String>,
    #[arg(long = "host-display", env = consts::ENV_DISPLAY, hide = true)]
    pub display: Option<String>,
    #[cfg(target_os = "linux")]
    #[arg(long = "host-xauthority", env = consts::ENV_XAUTHORITY, hide = true)]
    pub xauthority: Option<String>,
    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라."
    #[cfg(target_os = "linux")]
    #[arg(long = "host-notify-socket", env = consts::ENV_NOTIFY_SOCKET, hide = true)]
    pub notify_socket: Option<String>,
    #[arg(long = "host-wayland-display", env = consts::ENV_WAYLAND_DISPLAY, hide = true)]
    pub wayland_display: Option<String>,
    #[arg(long = "host-ssh-connection", env = consts::ENV_SSH_CONNECTION, hide = true)]
    pub ssh_connection: Option<String>,
    #[arg(long = "host-program-files", env = consts::ENV_PROGRAM_FILES, hide = true)]
    pub program_files: Option<String>,
    #[arg(long = "host-program-files-x86", env = consts::ENV_PROGRAM_FILES_X86, hide = true)]
    pub program_files_x86: Option<String>,
    #[arg(long = "host-gstreamer-root", env = consts::ENV_GSTREAMER_ROOT, hide = true)]
    pub gstreamer_root: Option<String>,
    #[arg(long = "host-gstreamer-root-x86", env = consts::ENV_GSTREAMER_ROOT_X86, hide = true)]
    pub gstreamer_root_x86: Option<String>,
}

#[cfg(all(target_os = "linux", feature = "desktop"))]
impl Environment {
    // 교시: "DGX Spark 37 등을 포함해 모든 타입과 아키텍처의 운영체계가 모두
    // 하나의 계정에 연결되어 네트워크, 가상사설망, 파일시스템, 원격데스크톱
    // 등이 동작해야 한다."
    // A system service starts with no DISPLAY; the X server the seat runs
    // names its display and its Xauthority file on its command line, read at
    // each use since the display manager starts after the service.
    pub async fn x11(
        &self,
    ) -> wasm_direct_core::result::Result<Option<wasm_direct_x11::Display>>
    {
        let (display, xauthority) = match &self.display {
            Some(display) => (Some(display.clone()), self.xauthority.clone()),
            None => seat().await,
        };
        wasm_direct_x11::Display::discover(
            display.as_deref(),
            xauthority.as_deref(),
        )
        .await
    }
}

#[cfg(all(target_os = "linux", feature = "desktop"))]
async fn seat() -> (Option<String>, Option<String>) {
    use polylogy_probe::sysfs;
    let Ok(processes) = sysfs::list(super::consts::PROCESS_ROOT).await else {
        return (None, None);
    };
    for process in processes {
        if process.name.parse::<u32>().is_err() {
            continue;
        }
        let Some(command) = sysfs::proc_text(&alloc::format!(
            "{}/{}/cmdline",
            super::consts::PROCESS_ROOT,
            process.name
        ))
        .await
        else {
            continue;
        };
        let arguments = command.split('\0').collect::<alloc::vec::Vec<_>>();
        let Some(program) = arguments.first().copied() else {
            continue;
        };
        if !super::consts::X_SERVERS
            .contains(&program.rsplit('/').next().unwrap_or_default())
        {
            continue;
        }
        let Some(display) = arguments.iter().copied().find(|value| {
            value.strip_prefix(':').is_some_and(|number| {
                !number.is_empty()
                    && number.bytes().all(|byte| byte.is_ascii_digit())
            })
        }) else {
            continue;
        };
        let xauthority = arguments
            .iter()
            .position(|value| *value == super::consts::X_SERVER_AUTH)
            .and_then(|index| arguments.get(index + 1))
            .map(|path| String::from(*path));
        return (Some(String::from(display)), xauthority);
    }
    (None, None)
}
