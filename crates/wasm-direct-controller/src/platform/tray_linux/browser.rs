//! Console activation uses the existing desktop browser's local socket.

use super::consts;
use alloc::{format, vec::Vec};
use polylogy_probe::sysfs;
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::AsRawFd, path::PathBuf, result::Result,
};

// 교시: "화면에는 심심하지 않게 Chrome 하나를 kiosk 모드 전체화면으로
// 계속 켜두고 새로고침 및 재사용하는 것을 권장한다."
// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
pub(super) async fn open(url: &str) -> Result<()> {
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
        let Some(profile) = profile else {
            continue;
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
    Err(ErrorKind::NotFound.into())
}
