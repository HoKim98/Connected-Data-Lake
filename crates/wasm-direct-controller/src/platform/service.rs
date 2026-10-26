//! Windows Service Control Manager lifecycle.
use crate::shutdown::Signal;
use core::time::Duration;
use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};
use windows_service::{
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    },
    service_dispatcher,
};

fn native(error: windows_service::Error) -> Error {
    match error {
        windows_service::Error::Winapi(error) => {
            Error::from_raw_os_error(error.raw_os_error().unwrap_or(
                windows_sys::Win32::Foundation::ERROR_GEN_FAILURE as i32,
            ))
        }
        _ => ErrorKind::InvalidInput.into(),
    }
}

// 교시: "상태 저장소, 설치 경로, 빌드 출력과 브라우저 프로필을 분리한다."
pub fn dispatch(
    name: &str,
    entry: extern "system" fn(u32, *mut *mut u16),
) -> Result<()> {
    service_dispatcher::start(name, entry).map_err(native)
}

pub(crate) struct Control {
    handle: ServiceStatusHandle,
}

impl Control {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub(crate) fn open(name: &str, signal: Signal) -> Result<Self> {
        let handle =
            service_control_handler::register(name, move |event| match event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    match signal.request_native() {
                        Ok(()) => ServiceControlHandlerResult::NoError,
                        Err(error) => ServiceControlHandlerResult::Other(error),
                    }
                }
                ServiceControl::Interrogate => {
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            })
            .map_err(native)?;
        let control = Self { handle };
        control.status(ServiceState::Running, ServiceExitCode::Win32(0))?;
        Ok(control)
    }

    fn status(&self, state: ServiceState, exit: ServiceExitCode) -> Result<()> {
        self.handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: if state == ServiceState::Running {
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
                } else {
                    ServiceControlAccept::empty()
                },
                exit_code: exit,
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            })
            .map_err(native)
    }

    pub(crate) fn close(self, result: &Result<()>) -> Result<()> {
        let exit = match result {
            Ok(()) => 0,
            Err(_) => 1,
        };
        self.status(
            ServiceState::Stopped,
            ServiceExitCode::ServiceSpecific(exit),
        )
    }
}
