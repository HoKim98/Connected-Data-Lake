//! The program the extension entry runs for the text of its status bar item:
//! it prints the generation of the workspace on its first line and the
//! counts of the local controller after it, or with `--dashboard` the page
//! of the dashboard after it, once the generation moves past the one of
//! `--after`; with `--install` it installs the controller.
#![no_std]
#![windows_subsystem = "windows"]

extern crate alloc;

mod consts;

use wasm_direct_core::{
    clap::{Arg, ArgAction, Command, value_parser},
    print::print,
    result::Result,
};
use wasm_direct_vscode::{
    dashboard::Dashboard, install::Install, status::Status,
};

use self::consts::{AFTER, CONTROLLER, DASHBOARD, NAME};

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고, 클릭한 경우 vscode extension 전용
// 대시보드로 안내, 여기서 대시보드는 콘솔의 것과 그대로 연동)" and "그 어떤
// 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야 한다." and "모든
// 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다. std::env 사용을
// 원천금지한다."
#[::wasm_direct_core::main]
async fn main() -> Result<()> {
    let switch = Arg::new(DASHBOARD)
        .long(DASHBOARD)
        .action(ArgAction::SetTrue);
    let after = Arg::new(AFTER).long(AFTER).value_parser(value_parser!(i64));
    let command = Command::new(NAME).arg(switch).arg(after);
    let matches = Install::switch(command).get_matches();
    if let Some(install) = Install::open(&matches) {
        install.run().await?;
    } else {
        let after = matches.get_one::<i64>(AFTER).copied();
        let dashboard = Dashboard::read(CONTROLLER, after).await?;
        let generation = dashboard.generation();
        if matches.get_flag(DASHBOARD) {
            print!("{generation}\n{}", dashboard.html());
        } else {
            let status = Status::read(CONTROLLER).await?;
            print!("{generation}\n{}", status.text());
        }
    }
    Ok(())
}
