//! Data Pond, the controller of one machine on wasm-direct-core eDMA.
#![no_std]
// 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이 없어야 한다.
// 컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이 없게 하라."
// The executable of Windows takes the window subsystem, so its start in a
// desktop session opens zero console windows.
#![windows_subsystem = "windows"]

use wasm_direct_core::result::Result;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
// The resident of Windows enters the engine library beside it on its main
// thread, where the engine raises its own runtime.
#[cfg(all(feature = "resident", windows))]
fn main() -> Result<()> {
    ::wasm_direct_controller::resident::Resident::run()
}

#[cfg(not(all(feature = "resident", windows)))]
#[::wasm_direct_core::main]
async fn main() -> Result<()> {
    ::wasm_direct_controller::engine::run().await
}
