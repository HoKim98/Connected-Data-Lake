//! The installer of Data Pond on Windows, run by WinGet with the switches of
//! its manifest: it deploys the MSIX package it carries behind itself.
// 교시: "GUI 도 없다." and "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는
// 일이 없어야 한다." The program runs in the windows subsystem, so neither
// WinGet nor a task opens a console for it.
#![no_std]
#![windows_subsystem = "windows"]

extern crate alloc;

mod consts;

#[cfg(windows)]
use alloc::{format, string::String};

use wasm_direct_core::{
    clap::{Arg, ArgAction, Command},
    result::Result,
};
#[cfg(windows)]
use wasm_direct_core::{fs::File, path::PathBuf};
#[cfg(windows)]
use wasm_direct_installer::deployment::Deployment;

#[cfg(windows)]
use wasm_direct_core::{
    builtins, fs::FileType, futures::TryStreamExt, tracing::warn,
};

#[cfg(windows)]
use self::consts::{DIGITS, OPEN, RELEASE};
use self::consts::{
    LOG, NAME, REMOVED, SILENT, TEMPORARY, TEMPORARY_ENV, UPDATE, USER,
    USER_ENV,
};

// 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을 원칙으로
// 한다." and "GUI 도 없다." and "모든 환경변수와 CLI 인자는 Clap 을 통해서
// 받아야만 한다. std::env 사용을 원천금지한다."
#[::wasm_direct_core::main]
async fn main() -> Result<()> {
    let silent = Arg::new(SILENT).long(SILENT).action(ArgAction::SetTrue);
    let log = Arg::new(LOG).long(LOG);
    let update = Arg::new(UPDATE).long(UPDATE).action(ArgAction::SetTrue);
    let removed = Arg::new(REMOVED).long(REMOVED).action(ArgAction::SetTrue);
    let user = Arg::new(USER).long(USER).env(USER_ENV).required(true);
    let temporary = Arg::new(TEMPORARY).long(TEMPORARY).env(TEMPORARY_ENV);
    let command = Command::new(NAME).arg(silent).arg(log).arg(update);
    let command = command.arg(removed).arg(user).arg(temporary);
    let matches = command.get_matches();
    cfg_select! {
        windows => {
            let user = matches.get_one::<String>(USER);
            let user = user.map_or("", String::as_str);
            // The stage of an install whose fault the log names.
            let mut step = OPEN;
            let installed = match Deployment::open() {
                Ok(deployment) if matches.get_flag(UPDATE) => {
                    deployment.update(user).await
                }
                Ok(deployment) if matches.get_flag(REMOVED) => {
                    deployment.removed().await
                }
                Ok(deployment) => deployment.install(user, &mut step).await,
                Err(error) => Err(error),
            };
            // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은
            // 로그 파일밖에 없어야 한다." The releases a controller outside
            // its package left in the temporary directory of the account
            // leave once the package stands.
            if let (Ok(()), Some(directory)) =
                (&installed, matches.get_one::<String>(TEMPORARY))
                && let Err(error) = clear(directory).await
            {
                warn!("failed to clear the earlier releases: {error}");
            }
            if let (Err(error), Some(log)) =
                (&installed, matches.get_one::<String>(LOG))
            {
                let file =
                    File::create(&PathBuf::try_new(log.as_str())?, false)
                        .await?;
                let line = format!("{step}: {error}\n");
                file.write_all(line.into_bytes()).await?;
                file.close().await?;
            }
            installed
        }
        _ => {
            drop(matches);
            Ok(())
        }
    }
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에
// 없어야 한다."
/// Removes from the temporary directory `directory` of the account each
/// release a controller outside its package started there, the files named
/// after the SHA-256 of their executable behind `RELEASE`; a removal that
/// fails writes one warning line and the next install removes it again.
#[cfg(windows)]
async fn clear(directory: &str) -> Result<()> {
    let directory = PathBuf::try_new(directory)?;
    let entries = builtins::fs_stream::listdir(&directory).await?;
    let entries: alloc::vec::Vec<_> = entries.try_collect().await?;
    let releases = entries
        .iter()
        .filter(|entry| matches!(entry.ty(), FileType::File))
        .filter_map(|entry| entry.name().ok()?.to_str().ok())
        .filter(|name| name.len() == RELEASE.len() + DIGITS)
        .filter(|name| name.starts_with(RELEASE));
    for name in releases {
        let path = directory.join(name);
        if let Err(error) = builtins::fs::unlink(&path).await {
            warn!("failed to remove the release {name}: {error}");
        }
    }
    Ok(())
}
