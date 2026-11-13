//! Native handles retain their eDMA owner across implementation changes.

#[cfg(windows)]
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;
#[cfg(windows)]
use wasm_direct_controller_engine::process::{
    Batch, Completion, Exit, Request,
};
#[cfg(not(windows))]
use wasm_direct_core::builtins;
use wasm_direct_core::result::Result;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
#[derive(Clone, Default)]
pub struct Processes {
    #[cfg(windows)]
    diagnostics: Option<crate::platform::Diagnostics>,
    #[cfg(all(windows, feature = "lifecycle"))]
    updates: Option<crate::update::Updates>,
}

impl fmt::Debug for Processes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Processes")
    }
}

impl Processes {
    // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
    // 로그 파일은 하나 뿐이다."
    #[cfg(windows)]
    pub(crate) fn set_diagnostics(
        &mut self,
        diagnostics: Option<crate::platform::Diagnostics>,
    ) {
        self.diagnostics = diagnostics;
    }

    #[cfg(all(windows, feature = "lifecycle", feature = "relay"))]
    pub(crate) async fn generations(
        &self,
    ) -> Result<Option<crate::update::Generations>> {
        match &self.updates {
            Some(updates) => updates.follow().await.map(Some),
            None => Ok(None),
        }
    }

    #[cfg(all(windows, feature = "lifecycle"))]
    pub(crate) async fn generation(
        &self,
    ) -> Result<Option<alloc::sync::Arc<crate::engine::Generation>>> {
        match &self.updates {
            Some(updates) => updates.acquire().await.map(Some),
            None => Ok(None),
        }
    }

    #[cfg(all(windows, feature = "lifecycle"))]
    pub(crate) fn follow(&mut self, updates: Option<crate::update::Updates>) {
        self.updates = updates;
    }

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    // The release task selects the module. This call retains that selection
    // until its future and result have both left the module.
    #[cfg(windows)]
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        request: Request,
    ) -> Result<T> {
        let request = serde_json::to_vec(&request)?;
        #[cfg(feature = "lifecycle")]
        if let Some(updates) = &self.updates {
            let generation = updates.acquire().await?;
            let response = generation.process(request).await?;
            return Ok(serde_json::from_slice(&response)?);
        }
        let response =
            wasm_direct_controller_engine::wasm_direct_controller_process(
                request,
            )
            .await?;
        Ok(serde_json::from_slice(&response)?)
    }

    #[cfg(windows)]
    pub(crate) async fn batch(&self, batch: Batch) -> Result<Vec<Exit>> {
        self.call(Request::Batch(batch)).await
    }

    // 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이
    // 없어야 한다." Every controller child starts through the core eDMA
    // spawn, which creates it windowless with CREATE_NO_WINDOW on Windows.
    // The eDMA interface fixes this disposition for every caller here.
    pub(crate) async fn spawn(
        &self,
        program: &str,
        arguments: &[&str],
        directory: &str,
        stdout: &str,
        stderr: &str,
    ) -> Result<u64> {
        cfg_select! {
            windows => {
                self.call(Request::Spawn {
                    program: program.to_string(),
                    arguments: arguments.iter().map(ToString::to_string).collect(),
                    directory: directory.to_string(),
                    stdout: stdout.to_string(),
                    stderr: stderr.to_string(),
                })
                .await
            }
            all(target_os = "linux", feature = "host") => {
                // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만
                // 가능하며, OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
                // A child receives its standard streams alone. Every other
                // descriptor of this resident closes at the child's exec, so
                // an ended connection or tunnel socket leaves with its owner.
                // SAFETY: The flag call changes descriptor flags alone.
                if unsafe {
                    libc::syscall(
                        libc::SYS_close_range,
                        3 as libc::c_uint,
                        libc::c_uint::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    )
                } != 0
                {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
                builtins::process::spawn(program, arguments, directory, stdout, stderr)
                    .await
            }
            _ => builtins::process::spawn(program, arguments, directory, stdout, stderr)
                .await,
        }
    }

    pub(crate) async fn status(&self, process: u64) -> Result<i32> {
        cfg_select! {
            windows => {
                self.call(Request::Status(process)).await
            }
            _ => builtins::process::status(process).await,
        }
    }

    pub(crate) async fn terminate(&self, process: u64) -> Result<()> {
        cfg_select! {
            windows => {
                self.call(Request::Terminate(process)).await
            }
            _ => builtins::process::terminate(process).await,
        }
    }

    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    #[cfg(windows)]
    pub(crate) async fn completion(&self, process: u64) -> Result<Completion> {
        self.call(Request::Release(process)).await
    }

    pub(crate) async fn release(&self, process: u64) -> Result<()> {
        cfg_select! {
            windows => {
                // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
                let completion = self.completion(process).await?;
                if completion.code != 0 {
                    if let Some(diagnostics) = &self.diagnostics {
                        diagnostics
                            .write(
                                crate::platform::DiagnosticLevel::Error,
                                format_args!(
                                    "process exits {}: {}",
                                    completion.code,
                                    String::from_utf8_lossy(&completion.error)
                                ),
                            )
                            .await?;
                    }
                    return Err(
                        wasm_direct_core::error::ErrorKind::ConnectionAborted
                            .into(),
                    );
                }
                Ok(())
            }
            _ => builtins::process::release(process).await,
        }
    }
}
