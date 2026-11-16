//! The EXE carries its package and delegates its lifetime to Windows.
//!
//! 교시: "exe 파일은 별도 crate 여야 한다"

use super::consts;
use clap::Parser;
use serde::Deserialize;
use std::{os::windows::process::ExitCodeExt, process::ExitCode};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{Error, ErrorKind},
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    Storage::Packaging::Appx::GetStagedPackagePathByFullName,
    System::{
        ApplicationInstallationAndServicing::{
            INSTALLUILEVEL_NONE, MsiInstallProductW, MsiSetInternalUI,
        },
        LibraryLoader::GetModuleFileNameW,
    },
    UI::WindowsAndMessaging::FindWindowW,
};

// 교시: "exe 파일은 별도 crate 여야 한다"
// Package extraction uses this installer's executable and Windows identity.
fn executable() -> Result<String> {
    let mut buffer = [0; consts::PATH_UNITS];
    let length = unsafe {
        GetModuleFileNameW(
            core::ptr::null_mut(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    } as usize;
    if length == 0 || length == buffer.len() {
        return Err(Error::last_os_error());
    }
    String::from_utf16(&buffer[..length])
        .map_err(|_| ErrorKind::InvalidData.into())
}

// 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을 원칙으로
// 한다."
fn staged(full_name: &str) -> Result<PathBuf> {
    let name: Vec<u16> = full_name.encode_utf16().chain(Some(0)).collect();
    let mut buffer = [0; consts::PATH_UNITS];
    let mut length = buffer.len() as u32;
    let status = unsafe {
        GetStagedPackagePathByFullName(
            name.as_ptr(),
            &mut length,
            buffer.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(Error::from_raw_os_error(status as i32));
    }
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(ErrorKind::InvalidData)?;
    let path = String::from_utf16(&buffer[..length])
        .map_err(|_| ErrorKind::InvalidData)?;
    PathBuf::try_from(path.replace('\\', "/"))
}

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Options {
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[arg(long, env = consts::TEMP_ENV, hide = true)]
    temporary: String,
    #[arg(long)]
    silent: bool,
    // 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
    // 수동 업데이트를 허가한다."
    #[arg(long)]
    recover: bool,
    // 교시: "삭제(초기화 포함) 시에는 Microsoft 가 정의한 데이터 디렉토리 등
    // 모든 흔적이 사라져야 한다." Package removal deletes the elevated logon
    // start that installation registered.
    #[arg(long)]
    remove: bool,
    #[arg(long)]
    log: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    bytes: u64,
    full_name: String,
    #[cfg(not(feature = "controller-inactive"))]
    source: String,
}

async fn read(file: &File, offset: u64, length: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(length);
    while bytes.len() < length {
        let position = offset + bytes.len() as u64;
        let remaining = (length - bytes.len()) as u64;
        if file
            .read_buf(&mut bytes, position as i64, remaining)
            .await?
            == 0
        {
            return Err(ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(bytes)
}

async fn extract(path: &PathBuf) -> Result<Package> {
    let executable = executable()?.replace('\\', "/");
    let file = File::open(
        &PathBuf::try_from(executable)?,
        FileOptions::default().read_only(),
    )
    .await?;
    let answer: Result<Package> = async {
        let footer = file
            .metadata
            .size
            .checked_sub(consts::FOOTER_BYTES as u64)
            .ok_or(ErrorKind::InvalidData)?;
        let bytes = read(&file, footer, consts::FOOTER_BYTES).await?;
        if &bytes[consts::LENGTH_BYTES..] != consts::MAGIC {
            return Err(ErrorKind::InvalidData.into());
        }
        let length = core::str::from_utf8(&bytes[..consts::LENGTH_BYTES])
            .map_err(|_| ErrorKind::InvalidData)?;
        let length = u64::from_str_radix(length, 16)
            .map_err(|_| ErrorKind::InvalidData)?;
        let metadata =
            footer.checked_sub(length).ok_or(ErrorKind::InvalidData)?;
        let package: Package = serde_json::from_slice(
            &read(&file, metadata, length as usize).await?,
        )?;
        let offset = metadata
            .checked_sub(package.bytes)
            .ok_or(ErrorKind::InvalidData)?;
        let output = File::create(path, false).await?;
        let copied = builtins::pipe::copy_piped(
            file.as_raw_fd(),
            offset as i64,
            output.as_raw_fd(),
            0,
            package.bytes,
        )
        .await;
        let closed = output.close().await;
        if copied? != package.bytes {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        closed?;
        Ok(package)
    }
    .await;
    let closed = file.close().await;
    let package = answer?;
    closed?;
    Ok(package)
}

// 교시: "가능하면 관리자 권한 승인 창을 띄우는 일이 없거나 최소화되도록
// 하라." Bundled dependencies share the installer's elevated lifetime.
// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치
// 과정이 일절 없어야 한다."
// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야
// 한다." Windows Installer takes the package path and properties directly.
fn drivers(directory: &PathBuf) -> u32 {
    unsafe { MsiSetInternalUI(INSTALLUILEVEL_NONE, core::ptr::null_mut()) };
    let properties: Vec<u16> = consts::MSI_PROPERTIES
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut result = 0;
    for name in consts::DRIVERS {
        let package: Vec<u16> = directory
            .join(name)
            .to_string()
            .replace('/', "\\")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let status = unsafe {
            MsiInstallProductW(package.as_ptr(), properties.as_ptr())
        };
        match status {
            0 => {}
            consts::REBOOT_REQUIRED => result = status,
            _ => return status,
        }
    }
    result
}

// 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가
// 끝나면 임시 디렉토리는 폐기되어야 함은 원칙이다."
async fn install(options: &Options) -> Result<u32> {
    let mut random = [0; consts::RANDOM_BYTES];
    builtins::clock::fill_random(&mut random).await?;
    let token = u128::from_le_bytes(random);
    let directory = PathBuf::try_from(options.temporary.replace('\\', "/"))?
        .join(&format!(
            "{}{token:0width$x}",
            consts::TEMP_PREFIX,
            width = consts::TOKEN_DIGITS,
        ));
    builtins::fs::mkdir(&directory, consts::TEMP_MODE, false).await?;
    let path = directory.join(consts::PACKAGE);
    let installed: Result<u32> = async {
        let package = extract(&path).await?;
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
        // 환경에서는 트레이 아이콘을 가져야 한다."
        let running =
            !unsafe { FindWindowW(consts::TRAY_CLASS, core::ptr::null()) }
                .is_null();
        // 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
        // 수동 업데이트를 허가한다."
        // A package without its resident recovers: Windows ends the
        // processes the ended resident left in this package before the Add.
        let recover = options.recover || !running;
        // 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
        // 수동 업데이트를 허가한다."
        // The elevated children an ended resident left stay beyond the
        // deployment's target shutdown; this elevated installer ends them.
        if recover {
            wasm_direct_controller_engine::package::release(&package.full_name)
                .await?;
        }
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
        // 연결이 끊기지 않게 하는 것을 포함한다."
        let deployed = cfg_select! {
            feature = "controller-inactive" => {
                if recover {
                    wasm_direct_controller_engine::package::recover(
                        &path.to_string(),
                        true,
                    )
                    .await
                } else {
                    wasm_direct_controller_engine::package::deploy(
                        &path.to_string(),
                        true,
                        running,
                    )
                    .await
                }
            },
            _ => wasm_direct_controller_engine::package::deploy_uri(
                &package.source,
                true,
                running && !recover,
                recover,
            )
            .await,
        };
        // 교시: "초기화 버튼을 눌러 설정과 로그를 사용자가 직접 삭제할
        // 수 있어야 하고"
        // Native Reset reopens the permanent package origin after temporary
        // installation files have been removed.
        let deployed = deployed.map_err(|error| error.into_core());
        // 교시: "최초 설치 이후에는 반드시 자동 업데이트를 통해 업데이트해야만
        // 함을 원칙으로 하며"
        // Each automatic update defers its registration while the resident
        // runs, and Windows keeps that deferral after a resident that ended.
        // A recovery whose Add meets it starts the registered resident, and
        // that resident's automatic update takes the served release.
        let deferred = recover
            && matches!(
                &deployed,
                Err(error) if *error.kind() == ErrorKind::ResourceBusy
            );
        if !deferred {
            deployed?;
        }
        let mut result = 0;
        if !running && !deferred {
            let installed = staged(&package.full_name)?;
            result = drivers(&installed);
        }
        // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
        // 제공하는 것에 동의한 것이다."
        // 교시: "가능하면 관리자 권한 승인 창을 띄우는 일이 없거나 최소화되도록
        // 하라." The elevated installer registers the logon start as an
        // elevated task, and the Start menu and tray hand off to that one
        // resident through activation. A fresh install or a recovery starts it
        // at once; a seamless update keeps the running resident.
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
        wasm_direct_controller_engine::package::task::register(
            consts::TASK_ARGUMENTS,
            recover,
        )?;
        Ok(result)
    }
    .await;
    let removed = match builtins::fs::unlink(&path).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    };
    let closed = builtins::fs::rmdir(&directory).await;
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    if let Err(error) = &installed
        && let Some(log) = &options.log
    {
        let file =
            File::create(&PathBuf::try_from(log.replace('\\', "/"))?, true)
                .await?;
        let message = format!("{error}\n");
        let written = file.write_to(0, message.as_bytes()).await;
        let closed = file.close().await;
        written?;
        closed?;
    }
    let result = installed?;
    removed?;
    closed?;
    Ok(result)
}

pub(super) fn run() -> ExitCode {
    let options = match Options::try_parse() {
        Ok(options) => options,
        Err(_) => return ExitCode::FAILURE,
    };
    // 교시: "삭제(초기화 포함) 시에는 Microsoft 가 정의한 데이터 디렉토리 등
    // 모든 흔적이 사라져야 한다." Removal deletes the logon registration with
    // the package, so the interactive session keeps no elevated start behind.
    if options.remove {
        return match wasm_direct_controller_engine::package::task::remove() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let result = options.runtime.clone().try_block_on(install(&options));
    match result {
        Ok(code) => ExitCode::from_raw(code),
        Err(_) => ExitCode::FAILURE,
    }
}
