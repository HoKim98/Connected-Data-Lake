//! The local listener selects one resident before configuration is loaded.

use core::net::SocketAddr;
#[cfg(any(
    windows,
    target_os = "linux",
    all(target_os = "macos", feature = "lifecycle")
))]
use core::time::Duration;
#[cfg(all(windows, feature = "lifecycle"))]
use wasm_direct_core::error::Error;
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::OwnedFd, result::Result,
};
#[cfg(all(windows, feature = "lifecycle"))]
use windows_sys::Win32::{
    Foundation::CloseHandle,
    Security::{
        GetTokenInformation, TOKEN_ELEVATION_TYPE, TOKEN_QUERY,
        TokenElevationType, TokenElevationTypeLimited,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

pub struct Activation {
    #[cfg(any(windows, target_os = "linux"))]
    pub listener: OwnedFd,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub owner: OwnedFd,
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
// The bound socket remains owned through startup and HTTP service.
// Concurrent activations observe its address before any log or tray exists.
pub async fn bind(address: SocketAddr) -> Result<Option<Activation>> {
    // Linux and macOS TCP listeners share ports. The resident owns the
    // corresponding eDMA datagram endpoint for its entire lifetime, including
    // startup.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let owner = match builtins::socket::bind_udp(address).await {
        Ok(owner) => owner,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::AlreadyExists | ErrorKind::AddrInUse
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    #[cfg(target_os = "linux")]
    match builtins::socket::connect_tcp(address).await {
        Ok(socket) => {
            let closed = socket.close().await;
            owner.close().await?;
            closed?;
            return Ok(None);
        }
        Err(error) if *error.kind() == ErrorKind::ConnectionRefused => (),
        Err(error) => {
            owner.close().await?;
            return Err(error);
        }
    }
    cfg_select! {
        // The macOS resident binds its HTTP listener after startup; the
        // datagram endpoint alone selects it.
        target_os = "macos" => Ok(Some(Activation { owner })),
        _ => loop {
            match builtins::socket::bind_tcp(address).await {
                Ok(listener) => {
                    return Ok(Some(Activation {
                        listener,
                        #[cfg(target_os = "linux")]
                        owner,
                    }));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::AlreadyExists | ErrorKind::AddrInUse
                    ) =>
                {
                    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
                    // A listening resident owns activation. A released
                    // Windows endpoint can retain its address while its TCP
                    // lifetime ends; this activation keeps its eDMA task
                    // until it binds.
                    match builtins::socket::connect_tcp(address).await {
                        Ok(socket) => {
                            socket.close().await?;
                            return Ok(None);
                        }
                        Err(error)
                            if *error.kind()
                                == ErrorKind::ConnectionRefused =>
                        {
                            crate::time::delay(Duration::from_millis(
                                super::consts::ACTIVATION_POLL_MILLISECONDS,
                            ))
                            .await?;
                        }
                        Err(error) => return Err(error),
                    }
                }
                Err(error) => return Err(error),
            }
        },
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
// 않게 하는 것을 포함한다."
// A successor keeps its eDMA task until the resident it succeeds releases
// the endpoint and the listener.
#[cfg(all(
    any(windows, target_os = "linux", target_os = "macos"),
    feature = "lifecycle"
))]
pub async fn adopt(address: SocketAddr) -> Result<Activation> {
    loop {
        if let Some(activation) = bind(address).await? {
            return Ok(activation);
        }
        crate::time::delay(Duration::from_millis(
            super::consts::ACTIVATION_POLL_MILLISECONDS,
        ))
        .await?;
    }
}

// 교시: "가능하면 관리자 권한 승인 창을 띄우는 일이 없거나 최소화되도록
// 하라."
// 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
// 제공하는 것에 동의한 것이다."
// A start holding the filtered half of a split administrator token releases
// its claim and runs the elevated logon start the installer registered; that
// start claims the listener, so the one resident holds the full token.
#[cfg(all(windows, feature = "lifecycle"))]
pub async fn handoff(
    activation: Activation,
    address: SocketAddr,
) -> Result<Option<Activation>> {
    if !limited()? {
        return Ok(Some(activation));
    }
    activation.listener.close().await?;
    if wasm_direct_controller_engine::package::task::run().is_ok() {
        return Ok(None);
    }
    bind(address).await
}

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
// Windows reports a limited elevation type only for a filtered token whose
// elevated counterpart exists.
#[cfg(all(windows, feature = "lifecycle"))]
fn limited() -> Result<bool> {
    let mut token = core::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        == 0
    {
        return Err(Error::last_os_error());
    }
    let mut kind: TOKEN_ELEVATION_TYPE = 0;
    let mut length = 0;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevationType,
            (&mut kind as *mut TOKEN_ELEVATION_TYPE).cast(),
            core::mem::size_of_val(&kind) as u32,
            &mut length,
        )
    };
    let error = (result == 0).then(Error::last_os_error);
    unsafe { CloseHandle(token) };
    if let Some(error) = error {
        return Err(error);
    }
    Ok(kind == TokenElevationTypeLimited)
}
