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
