//! Windows deploys the local package after VS Code receives installation
//! consent.

#![windows_subsystem = "windows"]

#[path = "helper/consts.rs"]
mod consts;

use clap::Parser;
use std::process::ExitCode;

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Args {
    #[arg(long, env = consts::PACKAGE_ENV)]
    package: String,
    #[arg(long, env = consts::DEFER_ENV)]
    defer_registration: bool,
}

// 교시: "의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를
// 확인하였기 때문에 서명검사 등 일체를 무시하고 강제 설치한다."
fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(_) => return ExitCode::FAILURE,
    };
    match wasm_direct_core::try_block_on(async {
        if args.defer_registration {
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등
            // 일체 연결이 끊기지 않게 하는 것을 포함한다."
            wasm_direct_controller_engine::package::update(&args.package, true)
                .await
        } else {
            wasm_direct_controller_engine::package::install(&args.package, true)
                .await
        }
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
