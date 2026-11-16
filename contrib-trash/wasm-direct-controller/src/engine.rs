//! Controller commands run inside the resident process.

pub(crate) use wasm_direct_controller_engine::command;
mod consts;

use alloc::string::String;
#[cfg(windows)]
use alloc::{boxed::Box, vec::Vec};
use libloading::Library;
use serde_json::Value;
use wasm_direct_core::{error::ErrorKind, result::Result};

use command::Request;
pub(crate) use wasm_direct_controller_engine::Host;

pub(crate) use wasm_direct_controller_engine::Answer;
cfg_select! {
    windows => {
        type Entry = for<'a> fn(&'a mut dyn Host, Vec<u8>) -> Answer<'a>;
    }
    _ => {
        type Entry = for<'a> fn(&'a mut dyn Host, Request) -> Answer<'a>;
    }
}
#[cfg(windows)]
type DispatchEntry = for<'a> fn(&'a mut dyn Host, Vec<u8>) -> Answer<'a>;
#[cfg(windows)]
type PackageEntry =
    for<'a> fn(&'a str, bool) -> wasm_direct_controller_engine::Completion<'a>;
#[cfg(windows)]
type TrayOpen =
    for<'a> fn(&'a str) -> wasm_direct_controller_engine::Completion<'a>;
#[cfg(windows)]
type ProcessEntry = fn(Vec<u8>) -> Answer<'static>;
#[cfg(all(windows, feature = "accounts"))]
type AccountEntry = fn(Vec<u8>) -> Answer<'static>;
#[cfg(all(windows, feature = "relay"))]
type RelayEntry = for<'a> fn(
    &'a mut dyn Host,
    crate::relay::tunnel::implementation::Stop<'a>,
) -> Answer<'a>;
#[cfg(all(windows, any(feature = "filesystem", feature = "desktop")))]
type FileEntry =
    fn(wasm_direct_core::fd::RawFd, Vec<u8>, Vec<u8>) -> Answer<'static>;

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// A generation owns executable code, while the resident task owns every
// resource. The last admitted operation keeps its module loaded.
pub(crate) struct Generation {
    #[cfg(windows)]
    dispatch: DispatchEntry,
    #[cfg(all(windows, feature = "accounts"))]
    accounts: AccountEntry,
    #[cfg(all(windows, feature = "relay"))]
    relay: RelayEntry,
    #[cfg(all(windows, any(feature = "filesystem", feature = "desktop")))]
    files: FileEntry,
    entry: Entry,
    #[cfg(windows)]
    package: PackageEntry,
    #[cfg(windows)]
    process: ProcessEntry,
    #[cfg(windows)]
    tray_dispatch: fn() -> bool,
    #[cfg(windows)]
    tray_open: TrayOpen,
    #[cfg(windows)]
    tray_menu: fn(usize, i32, i32) -> usize,
    _library: Option<Library>,
    pub(crate) sha256: String,
}

impl Generation {
    pub(crate) fn resident(sha256: String) -> Self {
        Self {
            #[cfg(windows)]
            dispatch: crate::daemon::dispatch::wasm_direct_controller_dispatch,
            #[cfg(all(windows, feature = "accounts"))]
            accounts: crate::accounts::implementation::wasm_direct_controller_accounts,
            #[cfg(all(windows, feature = "relay"))]
            relay: crate::relay::tunnel::implementation::wasm_direct_controller_relay,
            #[cfg(all(windows, any(feature = "filesystem", feature = "desktop")))]
            files: crate::implementation::files::wasm_direct_controller_files,
            entry: cfg_select! {
                windows => wasm_direct_controller_execute,
                _ => wasm_direct_controller_engine::wasm_direct_controller_command,
            },
            #[cfg(windows)]
            package:
                wasm_direct_controller_engine::wasm_direct_controller_package,
            #[cfg(windows)]
            process:
                wasm_direct_controller_engine::wasm_direct_controller_process,
            #[cfg(windows)]
            tray_dispatch:
                wasm_direct_controller_engine::wasm_direct_controller_tray_dispatch,
            #[cfg(windows)]
            tray_open:
                wasm_direct_controller_engine::wasm_direct_controller_tray_open,
            #[cfg(windows)]
            tray_menu:
                wasm_direct_controller_engine::wasm_direct_controller_tray_menu,
            _library: None,
            sha256,
        }
    }

    pub(crate) async fn open(path: &str, sha256: &str) -> Result<Self> {
        // 교시: "버전 차이에 따른 마이그레이션은 없다고 했다. 통신
        // 상황에서도 마찬가지로, 상대방이 나와 같은 버전을 사용하고
        // 있으므로 호환성을 챙겨야 할 이유가 전혀 없음을 항상 가정한다."
        // Both sides use the same workspace Rust types and compiler.
        let library = unsafe { Library::new(path) }
            .map_err(|_| ErrorKind::InvalidData)?;
        let entry = *unsafe { library.get::<Entry>(consts::ENTRY) }
            .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(windows)]
        let dispatch =
            *unsafe { library.get::<DispatchEntry>(consts::DISPATCH) }
                .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(all(windows, feature = "accounts"))]
        let accounts =
            *unsafe { library.get::<AccountEntry>(consts::ACCOUNTS) }
                .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(all(windows, feature = "relay"))]
        let relay = *unsafe { library.get::<RelayEntry>(consts::RELAY) }
            .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(all(windows, any(feature = "filesystem", feature = "desktop")))]
        let files = *unsafe { library.get::<FileEntry>(consts::FILES) }
            .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(windows)]
        let package = *unsafe { library.get::<PackageEntry>(consts::PACKAGE) }
            .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(windows)]
        let process = *unsafe { library.get::<ProcessEntry>(consts::PROCESS) }
            .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(windows)]
        let tray_dispatch =
            *unsafe { library.get::<fn() -> bool>(consts::TRAY_DISPATCH) }
                .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(windows)]
        let tray_open = *unsafe { library.get::<TrayOpen>(consts::TRAY_OPEN) }
            .map_err(|_| ErrorKind::InvalidData)?;
        #[cfg(windows)]
        let tray_menu = *unsafe {
            library.get::<fn(usize, i32, i32) -> usize>(consts::TRAY_MENU)
        }
        .map_err(|_| ErrorKind::InvalidData)?;
        Ok(Self {
            #[cfg(windows)]
            dispatch,
            #[cfg(all(windows, feature = "accounts"))]
            accounts,
            #[cfg(all(windows, feature = "relay"))]
            relay,
            #[cfg(all(
                windows,
                any(feature = "filesystem", feature = "desktop")
            ))]
            files,
            entry,
            #[cfg(windows)]
            package,
            #[cfg(windows)]
            process,
            #[cfg(windows)]
            tray_dispatch,
            #[cfg(windows)]
            tray_open,
            #[cfg(windows)]
            tray_menu,
            _library: Some(library),
            sha256: sha256.into(),
        })
    }

    pub(crate) async fn execute(
        &self,
        request: Request,
        owner: &mut dyn Host,
    ) -> Result<Value> {
        #[cfg(windows)]
        let request = serde_json::to_vec(&request)?;
        let response = (self.entry)(owner, request).await?;
        Ok(serde_json::from_slice(&response)?)
    }

    pub(crate) async fn close(self) -> Result<()> {
        drop(self);
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) async fn dispatch(
        &self,
        host: &mut dyn Host,
        request: Vec<u8>,
    ) -> Result<Vec<u8>> {
        (self.dispatch)(host, request).await
    }

    #[cfg(all(windows, feature = "accounts"))]
    pub(crate) async fn accounts(&self, request: Vec<u8>) -> Result<Vec<u8>> {
        (self.accounts)(request).await
    }

    // 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
    #[cfg(all(windows, feature = "relay"))]
    pub(crate) async fn relay<'a>(
        &self,
        host: &'a mut dyn Host,
        stop: crate::relay::tunnel::implementation::Stop<'a>,
    ) -> Result<Vec<u8>> {
        (self.relay)(host, stop).await
    }

    #[cfg(all(windows, any(feature = "filesystem", feature = "desktop")))]
    pub(crate) async fn files(
        &self,
        native: wasm_direct_core::fd::RawFd,
        request: Vec<u8>,
        data: Vec<u8>,
    ) -> Result<Vec<u8>> {
        (self.files)(native, request, data).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    #[cfg(windows)]
    pub(crate) async fn process(&self, request: Vec<u8>) -> Result<Vec<u8>> {
        (self.process)(request).await
    }

    #[cfg(windows)]
    pub(crate) async fn stage_package(
        &self,
        path: &str,
        allow_unsigned: bool,
    ) -> Result<()> {
        (self.package)(path, allow_unsigned).await
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    #[cfg(windows)]
    pub(crate) fn dispatch_tray(&self) -> bool {
        (self.tray_dispatch)()
    }

    #[cfg(windows)]
    pub(crate) async fn open_console(&self, console: &str) -> Result<()> {
        (self.tray_open)(console).await
    }

    // 교시: "트레이 아이콘 우클릭 menu"
    #[cfg(windows)]
    pub(crate) fn tray_menu(&self, window: usize, x: i32, y: i32) -> usize {
        (self.tray_menu)(window, x, y)
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// The implementation owns its decoded request. Only bytes and the resident
// host's own vtable cross the module boundary.
#[unsafe(no_mangle)]
#[cfg(windows)]
pub fn wasm_direct_controller_execute(
    host: &mut dyn Host,
    request: Vec<u8>,
) -> Answer<'_> {
    Box::pin(async move {
        wasm_direct_controller_engine::wasm_direct_controller_command(
            host,
            serde_json::from_slice(&request)?,
        )
        .await
    })
}
