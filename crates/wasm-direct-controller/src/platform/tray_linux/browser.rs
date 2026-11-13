//! Console activation uses the existing desktop browser's local socket.

use super::consts;
use crate::Settings;
use alloc::{format, string::String, vec::Vec};
use polylogy_probe::sysfs;
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::AsRawFd, path::PathBuf, result::Result,
};

// 교시: "화면에는 심심하지 않게 Chrome 하나를 kiosk 모드 전체화면으로
// 계속 켜두고 새로고침 및 재사용하는 것을 권장한다."
// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
pub(super) async fn open(settings: &Settings, url: &str) -> Result<()> {
    for process in sysfs::list(consts::PROCESS_ROOT).await? {
        if process.name.parse::<u32>().is_err() {
            continue;
        }
        let Some(command) = sysfs::proc_text(&format!(
            "{}/{}/cmdline",
            consts::PROCESS_ROOT,
            process.name
        ))
        .await
        else {
            continue;
        };
        let arguments = command.split('\0').collect::<Vec<_>>();
        let Some(program) = arguments.first().copied() else {
            continue;
        };
        if !consts::BROWSERS
            .contains(&program.rsplit('/').next().unwrap_or_default())
            || arguments
                .iter()
                .any(|value| value.starts_with(consts::PROCESS_TYPE))
        {
            continue;
        }
        let profile =
            arguments.iter().enumerate().find_map(|(index, value)| {
                value.strip_prefix(consts::PROFILE_VALUE).or_else(|| {
                    (*value == consts::PROFILE)
                        .then(|| arguments.get(index + 1).copied())
                        .flatten()
                })
            });
        // 교시: "DGX Spark 37 등 컨테이너 데스크톱 환경에서도 동작해야
        // 한다."
        // A desktop browser on its default profile keeps the socket in the
        // configuration directory of its own user.
        let profile = match profile {
            Some(profile) => String::from(profile),
            None => {
                let Some(environment) = sysfs::proc_text(&format!(
                    "{}/{}/environ",
                    consts::PROCESS_ROOT,
                    process.name
                ))
                .await
                else {
                    continue;
                };
                let variable = |name: &str| {
                    environment
                        .split('\0')
                        .find_map(|value| value.strip_prefix(name))
                };
                let Some(configuration) = variable(consts::CONFIGURATION_HOME)
                    .map(String::from)
                    .or_else(|| {
                        variable(consts::HOME).map(|home| {
                            format!("{home}/{}", consts::CONFIGURATION)
                        })
                    })
                else {
                    continue;
                };
                let name = program.rsplit('/').next().unwrap_or_default();
                let Some(directory) = consts::BROWSERS
                    .iter()
                    .position(|browser| *browser == name)
                    .map(|index| consts::PROFILES[index])
                else {
                    continue;
                };
                format!("{configuration}/{directory}")
            }
        };
        let socket =
            PathBuf::try_from(format!("{profile}/{}", consts::SOCKET))?;
        let socket = builtins::socket::connect_unix(&socket).await?;
        let answer = async {
            let mut message = consts::BROWSER_START.to_vec();
            message.extend_from_slice(program.as_bytes());
            message.push(0);
            message.extend_from_slice(url.as_bytes());
            builtins::socket::send_exact(&message, socket.as_raw_fd()).await?;
            let mut answer = Vec::<u8>::new();
            builtins::socket::recv(
                socket.as_raw_fd(),
                &mut answer,
                consts::BROWSER_RESPONSE_BYTES,
                false,
            )
            .await?;
            if answer != consts::BROWSER_ACK {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(())
        }
        .await;
        return answer.and(socket.close().await);
    }
    start(settings, url).await
}

// 교시: "DGX Spark 37 등 컨테이너 데스크톱 환경에서도 동작해야 한다."
// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야
// 한다."
// A desktop with no running browser opens the console through the desktop
// opener, started as the seat user in the environment of that user's session.
async fn start(settings: &Settings, url: &str) -> Result<()> {
    use wasm_direct_core::builtins::process;

    for process in sysfs::list(consts::PROCESS_ROOT).await? {
        if process.name.parse::<u32>().is_err() {
            continue;
        }
        let Some(status) = sysfs::proc_text(&format!(
            "{}/{}/status",
            consts::PROCESS_ROOT,
            process.name
        ))
        .await
        else {
            continue;
        };
        let identity = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|value| value.split_whitespace().next())
                .map(String::from)
        };
        let (Some(user), Some(group)) =
            (identity(consts::USER), identity(consts::GROUP))
        else {
            continue;
        };
        if user == consts::ROOT {
            continue;
        }
        let Some(environment) = sysfs::proc_text(&format!(
            "{}/{}/environ",
            consts::PROCESS_ROOT,
            process.name
        ))
        .await
        else {
            continue;
        };
        let environment = environment
            .split('\0')
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if !consts::SESSION
            .iter()
            .all(|name| environment.iter().any(|value| value.starts_with(name)))
        {
            continue;
        }
        let program = settings
            .tools()
            .resolve(consts::SWITCH)
            .await
            .ok_or(ErrorKind::NotFound)?;
        let user = format!("{}{user}", consts::SWITCH_USER);
        let group = format!("{}{group}", consts::SWITCH_GROUP);
        let arguments = [
            user.as_str(),
            group.as_str(),
            consts::SWITCH_GROUPS,
            consts::ENV,
            consts::ENV_CLEAR,
        ]
        .into_iter()
        .chain(environment.iter().copied())
        .chain([consts::OPENER, url])
        .collect::<Vec<_>>();
        let path = super::super::native_path(std::path::Path::new(&program))?;
        let directory = path.parent().ok_or(ErrorKind::InvalidInput)?;
        let handle =
            process::spawn(&program, &arguments, directory, "", "").await?;
        return match process::status(handle).await? {
            -1 => Ok(()),
            0 => process::release(handle).await,
            code => {
                process::release(handle).await?;
                wasm_direct_core::error::bail!(
                    Other,
                    "browser opener exits {code}"
                )
            }
        };
    }
    Err(ErrorKind::NotFound.into())
}
