//! The EXE carries its package and delegates its lifetime to Windows.
//!
//! 교시: "exe 파일은 별도 crate 여야 한다"

use super::consts;
use clap::Parser;
use serde::Deserialize;
use std::{
    os::windows::process::ExitCodeExt, process::ExitCode, time::Duration,
};
use wasm_direct_controller_engine::process::{Batch, Exit, Job, Request, Run};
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
    UI::WindowsAndMessaging::{
        FindWindowW, PostMessageW, WM_CANCELMODE, WM_CLOSE,
    },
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
    #[arg(long, env = consts::SYSTEM_ROOT_ENV, hide = true)]
    system_root: String,
    #[arg(long)]
    silent: bool,
    // 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
    // 수동 업데이트를 허가한다."
    #[arg(long)]
    recover: bool,
    #[arg(long)]
    log: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Package {
    bytes: u64,
    full_name: String,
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

// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
// The eDMA process batch observes the resident after its tray has retired.
async fn resident_processes(options: &Options) -> Result<Vec<String>> {
    let directory = options.system_root.replace('\\', "/");
    let program = PathBuf::try_from(directory.as_str())?.join(consts::TASKLIST);
    let request = Request::Batch(Batch {
        jobs: vec![Run {
            job: Job::new(consts::TASKLIST, &consts::TASKLIST_ARGUMENTS),
            program: Some(program.to_string()),
        }],
        directory,
        concurrency: consts::RECOVERY_CONCURRENCY,
        deadline_ms: u64::from(consts::RECOVERY_PROCESS_WAIT_MILLISECONDS),
        poll_ms: consts::RECOVERY_POLL_MILLISECONDS,
    });
    let response =
        wasm_direct_controller_engine::wasm_direct_controller_process(
            serde_json::to_vec(&request)?,
        )
        .await?;
    let responses: Vec<Exit> = serde_json::from_slice(&response)?;
    let response = responses.first().ok_or(ErrorKind::InvalidData)?;
    if !response.ok() {
        return Err(wasm_direct_core::error::error!(
            ConnectionAborted,
            "{}",
            response.reason()
        ));
    }
    Ok(response
        .stdout
        .lines()
        .filter(|line| {
            line.split('"').nth(consts::PROCESS_NAME_FIELD)
                == Some(consts::EXECUTABLE)
        })
        .filter_map(|line| line.split('"').nth(consts::PROCESS_ID_FIELD))
        .filter_map(|pid| pid.parse::<u32>().ok())
        .map(|pid| pid.to_string())
        .collect())
}

// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
// Deferred packages retain their running resident even when a deployment
// requests forced registration. This explicit installer recovery first asks
// the tray owner to finish, then reaps that same owner's tree through eDMA.
async fn recover_resident(options: &Options) -> Result<()> {
    let original = resident_processes(options).await?;
    if original.is_empty() {
        return Ok(());
    }
    let window = unsafe { FindWindowW(consts::TRAY_CLASS, core::ptr::null()) };
    if !window.is_null() {
        unsafe {
            PostMessageW(window, WM_CANCELMODE, 0, 0);
            PostMessageW(window, WM_CLOSE, 0, 0);
        }
    }
    let mut remaining = original.clone();
    for _ in 0..consts::RECOVERY_POLLS {
        builtins::time::sleep(Duration::from_millis(
            consts::RECOVERY_POLL_MILLISECONDS,
        ))
        .await?;
        remaining = resident_processes(options).await?;
        if remaining.is_empty() {
            return Ok(());
        }
        if remaining.iter().any(|pid| !original.contains(pid)) {
            return Err(ErrorKind::ResourceBusy.into());
        }
    }
    let directory = options.system_root.replace('\\', "/");
    let program = PathBuf::try_from(directory.as_str())?.join(consts::TASKKILL);
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // 예외는 없다." eDMA creates the native utility without a console window.
    for pid in remaining {
        let process = builtins::process::spawn(
            &program.to_string(),
            &["/PID", &pid, "/T", "/F"],
            &directory,
            "",
            "",
        )
        .await?;
        let status = builtins::process::wait(
            process,
            consts::RECOVERY_PROCESS_WAIT_MILLISECONDS,
        )
        .await?;
        if status < 0 {
            builtins::process::terminate(process).await?;
        }
        builtins::process::release(process).await?;
    }
    if !resident_processes(options).await?.is_empty() {
        return Err(ErrorKind::ResourceBusy.into());
    }
    Ok(())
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
        if options.recover {
            recover_resident(options).await?;
        }
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
        // 연결이 끊기지 않게 하는 것을 포함한다."
        let deployed = if options.recover {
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
        };
        if let Err(error) = deployed {
            if let Some(log) = &options.log {
                let file =
                    File::create(&PathBuf::try_from(log.as_str())?, true)
                        .await?;
                let written =
                    file.write_to(0, format!("{error}\n").as_bytes()).await;
                let closed = file.close().await;
                written?;
                closed?;
            }
            return Err(error.into_core());
        }
        let mut result = 0;
        if !running || options.recover {
            let installed = staged(&package.full_name)?;
            if !running {
                result = drivers(&installed);
            }
            // 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든
            // 제어가 즉각 가능하게 한다." The resident starts with every
            // driver result, and WinGet receives that result.
            // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
            // 예외는 없다."
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
            // The resident outlives this installer. Windows closes the
            // installer's process handle when installation exits.
            let _resident = builtins::process::spawn(
                &installed.join(consts::EXECUTABLE).to_string(),
                &consts::ARGUMENTS,
                &installed.to_string(),
                "",
                "",
            )
            .await?;
        }
        Ok(result)
    }
    .await;
    let removed = match builtins::fs::unlink(&path).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    };
    let closed = builtins::fs::rmdir(&directory).await;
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
    let result = options.runtime.clone().try_block_on(install(&options));
    match result {
        Ok(code) => ExitCode::from_raw(code),
        Err(_) => ExitCode::FAILURE,
    }
}
