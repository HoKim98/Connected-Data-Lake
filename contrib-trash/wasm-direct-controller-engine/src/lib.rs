//! Controller implementation loaded into the resident's eDMA task context.

extern crate alloc;

pub mod command;
mod consts;
#[cfg(all(windows, feature = "inventory"))]
mod inventory;
#[cfg(all(windows, feature = "lifecycle"))]
mod lifecycle;
#[cfg(all(windows, feature = "lifecycle"))]
pub mod package;
#[cfg(feature = "process")]
pub mod process;
#[cfg(all(windows, feature = "lifecycle"))]
mod tray;
#[cfg(all(windows, feature = "lifecycle"))]
pub use tray::Command as TrayCommand;

use alloc::{boxed::Box, vec::Vec};
use core::{future::Future, pin::Pin};
use serde_json::Value;
use wasm_direct_core::result::Result;

pub type Answer<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + 'a>>;
pub type ValueAnswer<'a> = Pin<Box<dyn Future<Output = Result<Value>> + 'a>>;
pub type Completion<'a> = Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// JSON containers remain inside the module that allocated them. Feature
// selection can change their layout; the module boundary carries bytes.
pub trait Host {
    fn call(&mut self, request: Vec<u8>) -> Answer<'_>;
}

struct Owner<'a>(&'a mut dyn Host);

impl command::Resources for Owner<'_> {
    fn call(&mut self, call: command::Call) -> ValueAnswer<'_> {
        Box::pin(async move {
            let request = serde_json::to_vec(&call)?;
            let response = self.0.call(request).await?;
            Ok(serde_json::from_slice(&response)?)
        })
    }
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_command(
    owner: &mut dyn Host,
    request: command::Request,
) -> Answer<'_> {
    Box::pin(async move {
        // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
        if let Some(call) = command::snapshot(&request) {
            return owner.call(serde_json::to_vec(&call)?).await;
        }
        let response = command::execute(&mut Owner(owner), request).await?;
        Ok(serde_json::to_vec(&response)?)
    })
}

// 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
// 컨트롤러를 무중단 배포하라."
#[cfg(all(windows, feature = "process"))]
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_process(request: Vec<u8>) -> Answer<'static> {
    Box::pin(native(async move {
        process::execute(serde_json::from_slice(&request)?).await
    }))
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
#[cfg(all(windows, feature = "lifecycle"))]
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_package(
    path: &str,
    allow_unsigned: bool,
) -> Completion<'_> {
    Box::pin(native(package::update(path, allow_unsigned)))
}

// 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
#[cfg(all(windows, feature = "lifecycle"))]
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_tray_dispatch() -> bool {
    tray::dispatch()
}

// 교시: "트레이 아이콘 우클릭 menu"
#[cfg(all(windows, feature = "lifecycle"))]
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_tray_menu(
    window: usize,
    x: i32,
    y: i32,
) -> usize {
    tray::menu(window, x, y)
}

// 교시: "트레이 아이콘이 컨트롤러여야 한다고"
#[cfg(all(windows, feature = "lifecycle"))]
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_tray_open(console: &str) -> Completion<'_> {
    Box::pin(native(tray::open(console)))
}

// Each module's local waker submits to the resident's imported runtime ABI.
// The enclosing request retains its host context for native owner callbacks.
#[cfg(all(windows, any(feature = "lifecycle", feature = "process")))]
async fn native<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    core::future::poll_fn(|_cx| {
        cfg_select! {
            feature = "guest" => {
                let mut context = core::task::Context::from_waker(
                    wasm_direct_core::runtime::current_waker(),
                );
                future.as_mut().poll(&mut context)
            }
            _ => future.as_mut().poll(_cx),
        }
    })
    .await
}
