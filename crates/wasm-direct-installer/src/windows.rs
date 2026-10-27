//! The EXE carries its package and delegates its lifetime to Windows.
//!
//! 교시: "exe 파일은 별도 crate 여야 한다"

use super::consts;
use clap::Parser;
use serde::Deserialize;
use std::process::ExitCode;
use wasm_direct_controller::platform;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::ErrorKind,
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Options {
    #[command(flatten)]
    runtime: RuntimeBuilder,
    #[arg(long, env = consts::TEMP_ENV, hide = true)]
    temporary: String,
    #[arg(long)]
    silent: bool,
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
    let executable = platform::executable().await?.replace('\\', "/");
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

// 교시: "다운로드는 여전히 임시 디렉토리에서 해야 하고, 다운로드가
// 끝나면 임시 디렉토리는 폐기되어야 함은 원칙이다."
async fn install(options: &Options) -> Result<()> {
    let mut random = [0; consts::RANDOM_BYTES];
    builtins::clock::fill_random(&mut random).await?;
    let directory =
        PathBuf::try_from(options.temporary.replace('\\', "/"))?.join(
            &format!("{}{}", consts::TEMP_PREFIX, wasm_direct_fs::hex(&random)),
        );
    builtins::fs::mkdir(&directory, consts::TEMP_MODE, false).await?;
    let path = directory.join(consts::PACKAGE);
    let installed: Result<()> = async {
        let package = extract(&path).await?;
        let running =
            platform::activation::running(platform::default_listen()).await?;
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
        // 연결이 끊기지 않게 하는 것을 포함한다."
        if let Err(error) = wasm_direct_controller_engine::package::deploy(
            &path.to_string(),
            true,
            running,
        )
        .await
        {
            if let Some(log) = &options.log {
                wasm_direct_console::io::write(
                    log,
                    format!("{error}\n").as_bytes(),
                )
                .await?;
            }
            return Err(error.into_core());
        }
        if !running {
            let installed =
                platform::package::Package::staged(&package.full_name)?;
            // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
            // 예외는 없다."
            let process = builtins::process::spawn(
                &installed.join(consts::EXECUTABLE).to_string(),
                &consts::ARGUMENTS,
                &installed.to_string(),
                "",
                "",
            )
            .await?;
            builtins::process::release(process).await?;
        }
        Ok(())
    }
    .await;
    let removed = match builtins::fs::unlink(&path).await {
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    };
    let closed = builtins::fs::rmdir(&directory).await;
    installed.and(removed).and(closed)
}

pub(super) fn run() -> ExitCode {
    let options = match Options::try_parse() {
        Ok(options) => options,
        Err(_) => return ExitCode::FAILURE,
    };
    let result = options.runtime.clone().try_block_on(install(&options));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
