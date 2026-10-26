//! A replaceable command engine has no ownership of native connections.

pub(crate) mod command;
mod consts;

use alloc::{format, string::String};
use core::{net::SocketAddr, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd},
    futures::{self, FutureExt},
    result::Result,
};
use wasm_direct_http::{
    HttpClient, HttpHandle, HttpResponse, HttpRoutePattern, HttpServer,
    StaticHttpRouter,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
    System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_SYNCHRONIZE,
        WaitForSingleObject,
    },
};

use self::{
    command::{Plan, Request},
    consts::*,
};

struct Ready {
    port: u16,
    process: u32,
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
// 않게 하는 것을 포함한다."
// Native owners remain in the resident. Only command admission enters this
// process; finishing it cannot close a mount, tunnel or desktop stream.
pub(crate) struct Process {
    handle: u64,
    address: SocketAddr,
    pub(crate) process: u32,
    pub(crate) sha256: String,
}

impl Process {
    pub(crate) async fn open(
        settings: &crate::Settings,
        executable: &str,
        sha256: &str,
    ) -> Result<Self> {
        // 교시: "컨트롤러 파생을 포함해 모든 컨트롤러 생애주기에서
        // 로그 파일은 하나 뿐이다."
        // This GUI executable needs no shell adapter or disk handshake.
        let listener =
            builtins::socket::bind_tcp(([127, 0, 0, 1], 0).into()).await?;
        builtins::socket::listen(listener.as_raw_fd(), BACKLOG).await?;
        let address: SocketAddr = (
            [127, 0, 0, 1],
            crate::peer::local_port(listener.as_raw_fd())?,
        )
            .into();
        let parent = unsafe { GetCurrentProcessId() }.to_string();
        let ready = address.to_string();
        let diagnostics = settings.listen.to_string();
        let spawned = builtins::process::spawn(
            executable,
            &[
                "engine",
                "--parent",
                &parent,
                "--ready",
                &ready,
                "--diagnostics",
                &diagnostics,
            ],
            &settings.state.to_string_lossy(),
            "",
            "",
        )
        .await;
        let handle = match spawned {
            Ok(handle) => handle,
            Err(error) => {
                let _ = listener.close().await;
                return Err(error);
            }
        };
        let started = readiness(&listener, address, handle).await;
        let closed = listener.close().await;
        let started = started.and_then(|ready| closed.map(|()| ready));
        match started {
            Ok(ready) => Ok(Self {
                handle,
                address: ([127, 0, 0, 1], ready.port).into(),
                process: ready.process,
                sha256: sha256.into(),
            }),
            Err(error) => {
                builtins::process::terminate(handle).await?;
                builtins::process::release(handle).await?;
                Err(error)
            }
        }
    }

    pub(crate) async fn plan(&self, request: Request) -> Result<Plan> {
        let mut client = HttpClient::connect(self.address).await?;
        let answer = async {
            let mut operation = client.post(PLAN);
            operation.header("Host", &self.address.to_string())?;
            operation.header("Content-Type", "application/json")?;
            let response = operation
                .body(&serde_json::to_vec(&request)?)
                .await?
                .response()
                .await?;
            let status = response.status();
            let body = response.body().await?;
            if status != 200 {
                bail!(
                    InvalidInput,
                    "command engine: {}",
                    String::from_utf8_lossy(&body)
                );
            }
            Ok(serde_json::from_slice(&body)?)
        }
        .await;
        let closed = client.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn close(self) -> Result<()> {
        // The admission owner serializes plan replies before retiring this
        // process. All admitted native operations run in their own owners.
        builtins::process::terminate(self.handle).await?;
        builtins::process::release(self.handle).await
    }
}

async fn startup(handle: u64, deadline: u64) -> Result<()> {
    loop {
        if builtins::process::status(handle).await? != RUNNING {
            bail!(ConnectionAborted, "command engine exited during startup");
        }
        if crate::tool::now_ms().await >= deadline {
            return Err(ErrorKind::TimedOut.into());
        }
        builtins::time::sleep(Duration::from_millis(POLL_MILLISECONDS)).await?;
    }
}

async fn readiness(
    listener: &OwnedFd,
    address: SocketAddr,
    handle: u64,
) -> Result<Ready> {
    let deadline = crate::tool::now_ms().await + START_SECONDS * 1000;
    let connection = {
        let accepted = builtins::socket::accept(listener.as_raw_fd()).fuse();
        let stopped = startup(handle, deadline).fuse();
        futures::pin_mut!(accepted, stopped);
        futures::select! {
            value = accepted => value?,
            stopped = stopped => {
                if let Ok(wake) = builtins::socket::connect_tcp(address).await {
                    let _ = wake.close().await;
                }
                if let Ok(socket) = accepted.await {
                    let _ = socket.close().await;
                }
                stopped?;
                return Err(ErrorKind::Interrupted.into());
            },
        }
    };
    let fd = connection.as_raw_fd();
    let received = async {
        let mut bytes = alloc::vec::Vec::with_capacity(READY_BYTES);
        while bytes.len() < READY_BYTES {
            let remaining = (READY_BYTES - bytes.len()) as u64;
            if builtins::socket::recv(fd, &mut bytes, remaining, false).await?
                == 0
            {
                return Err(ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(Ready {
            port: u16::from_le_bytes([bytes[0], bytes[1]]),
            process: u32::from_le_bytes([
                bytes[2], bytes[3], bytes[4], bytes[5],
            ]),
        })
    }
    .fuse();
    let stopped = startup(handle, deadline).fuse();
    let result = {
        futures::pin_mut!(received, stopped);
        futures::select! {
            value = received => value,
            stopped = stopped => {
                crate::http::shutdown(fd);
                let _ = received.await;
                stopped.and(Err(ErrorKind::Interrupted.into()))
            },
        }
    };
    let closed = connection.close().await;
    result.and_then(|ready| closed.map(|()| ready))
}

struct Parent(HANDLE);

impl Drop for Parent {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
// 하라." The engine also belongs to that same resident lifetime.
pub async fn run(
    parent: u32,
    ready: SocketAddr,
    diagnostics: SocketAddr,
) -> Result<()> {
    let result = serve(parent, ready).await;
    if let Err(error) = &result {
        let _ = crate::platform::Diagnostics::remote(diagnostics)
            .write(crate::platform::DiagnosticLevel::Error, error)
            .await;
    }
    result
}

async fn serve(parent: u32, ready: SocketAddr) -> Result<()> {
    let parent = Parent(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, parent) });
    if parent.0.is_null() {
        return Err(ErrorKind::NotFound.into());
    }
    let mut server: HttpServer<StaticHttpRouter> =
        HttpServer::bind(([127, 0, 0, 1], 0).into(), BACKLOG).await?;
    let port = crate::peer::local_port(server.as_raw_fd())?;
    server.register(0, HttpRoutePattern::from_static(ROUTE), || Some(plan));
    let (connections, work) =
        crate::http::Connections::open(server, false).await?;
    let connection = builtins::socket::connect_tcp(ready).await?;
    let mut bytes = port.to_le_bytes().to_vec();
    bytes.extend(unsafe { GetCurrentProcessId() }.to_le_bytes());
    let sent = async {
        let mut offset = 0;
        while offset < bytes.len() {
            let count = builtins::socket::send(
                &bytes[offset..],
                connection.as_raw_fd(),
                (bytes.len() - offset) as u64,
                false,
            )
            .await? as usize;
            if count == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            offset += count;
        }
        Ok(())
    }
    .await;
    let closed = connection.close().await;
    sent.and(closed)?;
    let stopping = async {
        let stopped = async {
            loop {
                if unsafe { WaitForSingleObject(parent.0, 0) } == WAIT_OBJECT_0
                {
                    return Ok(());
                }
                builtins::time::sleep(Duration::from_millis(
                    PARENT_POLL_MILLISECONDS,
                ))
                .await?;
            }
        }
        .fuse();
        let serving = connections.next().fuse();
        let answer = {
            futures::pin_mut!(stopped, serving);
            futures::select! {
                value = stopped => value,
                value = serving => value,
            }
        };
        let closed = connections.close().await;
        answer.and(closed)
    };
    // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // The task that bound the listener also submits and consumes accepts.
    let (stopped, served) = futures::join!(stopping, work);
    stopped.and(served)
}

async fn plan(mut handle: HttpHandle) -> Result<HttpResponse> {
    let result = async {
        let body = handle.body().await?;
        command::prepare(serde_json::from_slice(&body)?)
    }
    .await;
    let (status, bytes) = match result {
        Ok(plan) => (200, serde_json::to_vec(&plan)?),
        Err(error) => (400, format!("{error}").into_bytes()),
    };
    handle.response(status).await?.body(bytes).await
}
