//! Resolve the interactive user's desktop without executing a shell.
use crate::platform::Environment;
use alloc::string::String;
use wasm_direct_core::{builtins, fs::FileType, path::PathBuf};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
cfg_select! {
    unix => {
        async fn resolve(environment: &Environment) -> Option<String> {
            let home = environment.home.as_ref()?;
            #[cfg(target_os = "linux")]
            {
                let config = environment
                    .config_home
                    .clone()
                    .unwrap_or_else(|| alloc::format!("{home}/.config"));
                let path = PathBuf::try_from(
                    alloc::format!("{config}/user-dirs.dirs").as_str(),
                )
                .ok()?;
                if let Ok(contents) = wasm_direct_core::fs::read_to_string(&path).await
                {
                    for line in contents.lines() {
                        let Some(value) = line.trim().strip_prefix("XDG_DESKTOP_DIR=")
                        else {
                            continue;
                        };
                        let value = value.trim().trim_matches('"');
                        let path = value.strip_prefix("$HOME").map_or_else(
                            || String::from(value),
                            |suffix| alloc::format!("{home}{suffix}"),
                        );
                        if path.starts_with('/') && !path.contains(['$', '`']) {
                            return Some(path);
                        }
                    }
                }
            }
            Some(alloc::format!("{home}/Desktop"))
        }
    }
    windows => {
        async fn resolve(_environment: &Environment) -> Option<String> {
            use windows_sys::Win32::Foundation::MAX_PATH;
            use windows_sys::Win32::UI::Shell::{
                CSIDL_DESKTOPDIRECTORY, SHGetFolderPathW,
            };
            let mut path = [0u16; MAX_PATH as usize];
            // SAFETY: The shell receives a writable MAX_PATH buffer and the current
            // user's token. Redirected and OneDrive desktops are resolved by Windows.
            if unsafe {
                SHGetFolderPathW(
                    core::ptr::null_mut(),
                    CSIDL_DESKTOPDIRECTORY as i32,
                    core::ptr::null_mut(),
                    0,
                    path.as_mut_ptr(),
                )
            } < 0
            {
                return None;
            }
            let length = path.iter().position(|unit| *unit == 0)?;
            String::from_utf16(&path[..length]).ok()
        }
    }
}

pub async fn path(environment: &Environment) -> Option<String> {
    let path = resolve(environment).await?;
    let native = PathBuf::try_from(path.replace('\\', "/").as_str()).ok()?;
    let metadata = builtins::fs::statx(&native).await.ok()?;
    matches!(metadata.ty(), FileType::Directory).then_some(path)
}
