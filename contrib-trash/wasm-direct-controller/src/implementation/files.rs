//! File implementations reconstruct their own context from resident values.

use super::{Native, consts};
use crate::{Settings, Subsystems, platform};
use alloc::{boxed::Box, string::String, vec::Vec};
use core::net::SocketAddr;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_console::{Config, Document, User};
use wasm_direct_core::{
    error::ErrorKind, fd::RawFd, path::PathBuf, result::Result,
};
use wasm_direct_fs_websocket::Reply;

#[derive(Deserialize, Serialize)]
struct Context {
    subsystems: Subsystems,
    environment: platform::Environment,
    config: Config,
    config_path: String,
    state: PathBuf,
    listen: SocketAddr,
    share_roots: Vec<PathBuf>,
    rescan_secs: u64,
    update_secs: u64,
}

#[derive(Deserialize, Serialize)]
struct Request {
    context: Context,
    user: User,
    document: Document,
    location: Option<String>,
    operation: Value,
}

// 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
// No Settings, Document, serde container or owner pointer crosses a generation.
pub(crate) fn request(
    settings: &Settings,
    user: &User,
    document: &Document,
    location: Option<String>,
    operation: Value,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&Request {
        context: Context {
            subsystems: settings.subsystems.clone(),
            environment: settings.environment.clone(),
            config: settings.config.clone(),
            config_path: settings.config_path.to_string(),
            state: settings.state.clone(),
            listen: settings.listen,
            share_roots: settings.share_roots.clone(),
            rescan_secs: settings.rescan_secs,
            update_secs: settings.update_secs,
        },
        user: user.clone(),
        document: document.clone(),
        location,
        operation,
    })?)
}

impl Context {
    async fn settings(self, native: Native) -> Result<Settings> {
        let filesystem = native.store(None).await?;
        // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
        // 로그 파일은 하나 뿐이다."
        let diagnostics = platform::Diagnostics::remote(self.listen);
        let mut processes = crate::process::Processes::default();
        processes.set_diagnostics(Some(diagnostics.clone()));
        Ok(Settings {
            processes,
            #[cfg(all(windows, feature = "inventory"))]
            probes: None,
            // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
            // 로그 파일은 하나 뿐이다."
            diagnostics: Some(diagnostics),
            logging: platform::DiagnosticOptions::default(),
            #[cfg(feature = "desktop")]
            clipboard: None,
            file_roots: None,
            subsystems: self.subsystems,
            environment: self.environment,
            config: self.config,
            config_path: self.config_path.try_into()?,
            preferences: None,
            state: self.state,
            listen: self.listen,
            share_roots: self.share_roots,
            rescan_secs: self.rescan_secs,
            update_secs: self.update_secs,
            shutdown: crate::shutdown::Signal::default(),
            filesystem,
            native: Some(native),
        })
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// The resident file worker pins this module and its native endpoint through
// completion. The common installed core DLL owns its eDMA task and handles.
#[unsafe(no_mangle)]
pub fn wasm_direct_controller_files(
    native: RawFd,
    request: Vec<u8>,
    data: Vec<u8>,
) -> crate::engine::Answer<'static> {
    Box::pin(async move {
        let mut request: Request = serde_json::from_slice(&request)?;
        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        #[cfg(windows)]
        crate::files::catalog::request(
            &request.document,
            &mut request.location,
            &mut request.operation,
        );
        let mut settings =
            request.context.settings(Native::borrowed(native)?).await?;
        // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
        // wasm-direct-core task spawn + pipe2 로"
        // This generation owns its request signal through network completion
        // and closes its queue before the retained implementation returns.
        let (shutdown, shutdown_work) = crate::shutdown::Signal::open().await?;
        settings.shutdown = shutdown;
        let result: Result<Vec<u8>> = async {
            // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
            // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            // Workspace records use the same retained native I/O owner and its
            // selected DLL. The original workspace queue keeps no new requests.
            let workspace = cfg_select! {
                feature = "filesystem" => {
                    request.operation["operation"]
                        == crate::workspace::OPERATION
                }
                _ => false,
            };
            let reply = if workspace {
                #[derive(Deserialize)]
                struct Workspace {
                    path: String,
                    method: String,
                    body: Vec<u8>,
                }
                let workspace: Workspace =
                    serde_json::from_value(request.operation)?;
                Reply {
                    metadata: crate::workspace::dispatch(
                        &settings,
                        &request.user,
                        &workspace.path,
                        &workspace.method,
                        &workspace.body,
                    )
                    .await?,
                    data: Vec::new(),
                }
            } else {
                match request.location {
                    Some(location) => {
                        crate::files::execute_binary(
                            &settings,
                            &request.user,
                            &request.document,
                            &location,
                            &request.operation,
                            &data,
                        )
                        .await?
                    }
                    None => Reply {
                        metadata: crate::files::execute(
                            &settings,
                            &request.user,
                            &request.document,
                            &request.operation,
                        )
                        .await?,
                        data: Vec::new(),
                    },
                }
            };
            let metadata = serde_json::to_vec(&reply.metadata)?;
            let mut bytes = Vec::with_capacity(
                consts::FRAME_HEADER + metadata.len() + reply.data.len(),
            );
            bytes.extend_from_slice(&(metadata.len() as u64).to_le_bytes());
            bytes.extend_from_slice(&metadata);
            bytes.extend_from_slice(&reply.data);
            Ok(bytes)
        }
        .await;
        let closed = settings.shutdown.close().await;
        let completed = shutdown_work.busy_join().await;
        let bytes = result?;
        closed?;
        completed?;
        Ok(bytes)
    })
}

pub(crate) fn reply(bytes: Vec<u8>) -> Result<Reply> {
    let header = bytes
        .get(..consts::FRAME_HEADER)
        .ok_or(ErrorKind::InvalidData)?;
    let length = usize::try_from(u64::from_le_bytes(
        header.try_into().map_err(|_| ErrorKind::InvalidData)?,
    ))
    .map_err(|_| ErrorKind::InvalidData)?;
    let end = consts::FRAME_HEADER
        .checked_add(length)
        .ok_or(ErrorKind::InvalidData)?;
    let metadata = bytes
        .get(consts::FRAME_HEADER..end)
        .ok_or(ErrorKind::InvalidData)?;
    Ok(Reply {
        metadata: serde_json::from_slice(metadata)?,
        data: bytes[end..].to_vec(),
    })
}
