//! Replaceable controllers execute against persistent eDMA resource owners.

pub(crate) mod command;
mod consts;
mod protocol;

use alloc::{format, string::String};
use core::{future::Future, net::SocketAddr, time::Duration};
use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, OwnedFd},
    futures::{self, FutureExt},
    result::Result,
};
use wasm_direct_http::{
    HttpHandle, HttpMethod, HttpResponse, HttpRoutePattern, HttpServer,
    StaticHttpRouter,
};
use wasm_direct_tls::websocket::Client;

use self::{
    command::{Call, Request},
    consts::*,
    protocol::{Channel, Message, Reply},
};

struct Ready {
    port: u16,
    connection: OwnedFd,
}

// Each admitted operation holds its generation through the final owner reply.
pub(crate) struct Process {
    handle: u64,
    address: SocketAddr,
    lifetime: OwnedFd,
    pub(crate) process: u64,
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
        let (listener, address) = bind().await?;
        builtins::socket::listen(listener.as_raw_fd(), BACKLOG).await?;
        let ready = address.to_string();
        let diagnostics = settings.listen.to_string();
        let spawned = builtins::process::spawn(
            executable,
            &["engine", "--ready", &ready, "--diagnostics", &diagnostics],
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
        let started = match (started, closed) {
            (Ok(ready), Ok(())) => Ok(ready),
            (Ok(ready), Err(error)) => {
                let _ = ready.connection.close().await;
                Err(error)
            }
            (Err(error), _) => Err(error),
        };
        match started {
            Ok(ready) => {
                let candidate = Self {
                    handle,
                    address: ([127, 0, 0, 1], ready.port).into(),
                    lifetime: ready.connection,
                    process: handle,
                    sha256: sha256.into(),
                };
                let ready = candidate
                    .execute(
                        Request {
                            path: "/v1/healthz".into(),
                            method: "GET".into(),
                            body: alloc::vec::Vec::new(),
                            controller: String::new(),
                            console_origin: String::new(),
                        },
                        |_| async { Err(ErrorKind::Unsupported.into()) },
                    )
                    .await;
                match ready {
                    Ok(value) if value["controller"] == true => Ok(candidate),
                    result => {
                        let _ = candidate.close().await;
                        result?;
                        Err(ErrorKind::InvalidData.into())
                    }
                }
            }
            Err(error) => {
                builtins::process::terminate(handle).await?;
                builtins::process::release(handle).await?;
                Err(error)
            }
        }
    }

    pub(crate) async fn execute<F, W>(
        &self,
        request: Request,
        mut owner: F,
    ) -> Result<Value>
    where
        F: FnMut(Call) -> W,
        W: Future<Output = Result<Value>>,
    {
        let mut client =
            Client::connect(&format!("ws://{}{EXECUTE}", self.address)).await?;
        let answer = async {
            let mut channel = Channel::new(&mut client);
            channel.send(&request).await?;
            loop {
                match channel.recv::<Message>().await? {
                    Message::Call(call) => {
                        channel.send(&Reply::from(owner(call).await)).await?;
                    }
                    Message::Done(reply) => return reply.into_result(),
                }
            }
        }
        .await;
        let closed = client.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn close(self) -> Result<()> {
        // The release owner closes this generation after its final lease.
        let ended = self.lifetime.close().await;
        let deadline =
            crate::tool::now_ms().await + u64::from(CLOSE_MILLISECONDS);
        loop {
            match builtins::process::status(self.handle).await {
                Ok(RUNNING) => (),
                Ok(_) => break,
                Err(error) => {
                    let _ = builtins::process::terminate(self.handle).await;
                    let _ = builtins::process::release(self.handle).await;
                    return Err(error);
                }
            }
            if crate::tool::now_ms().await >= deadline {
                builtins::process::terminate(self.handle).await?;
                break;
            }
            builtins::time::sleep(Duration::from_millis(POLL_MILLISECONDS))
                .await?;
        }
        let released = builtins::process::release(self.handle).await;
        ended.and(released)
    }
}

async fn startup(handle: u64, deadline: u64) -> Result<()> {
    loop {
        if builtins::process::status(handle).await? != RUNNING {
            bail!(
                ConnectionAborted,
                "controller generation exited during startup"
            );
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
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }
    .fuse();
    let stopped = startup(handle, deadline).fuse();
    let result = {
        futures::pin_mut!(received, stopped);
        futures::select! {
            value = received => value,
            stopped = stopped => {
                let closed = connection.close().await;
                let _ = received.await;
                stopped?;
                closed?;
                return Err(ErrorKind::Interrupted.into());
            },
        }
    };
    match result {
        Ok(port) => Ok(Ready { port, connection }),
        Err(error) => {
            let _ = connection.close().await;
            Err(error)
        }
    }
}

// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로 제거되도록
// 하라." The engine also belongs to that same resident lifetime.
pub async fn run(ready: SocketAddr, diagnostics: SocketAddr) -> Result<()> {
    let result = serve(ready).await;
    if let Err(error) = &result {
        let _ = crate::platform::Diagnostics::remote(diagnostics)
            .write(crate::platform::DiagnosticLevel::Error, error)
            .await;
    }
    result
}

async fn serve(ready: SocketAddr) -> Result<()> {
    let (mut server, port) = bind_http().await?;
    server.register(0, HttpRoutePattern::from_static(ROUTE), || Some(execute));
    let (connections, work) =
        crate::http::Connections::open(server, false).await?;
    let connection = builtins::socket::connect_tcp(ready).await?;
    let bytes = port.to_le_bytes();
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
    if let Err(error) = sent {
        let _ = connection.close().await;
        return Err(error);
    }
    let descriptor = connection.as_raw_fd();
    let stopping = async move {
        let mut lifetime = Some(connection);
        let stopped = async {
            let mut bytes = alloc::vec::Vec::<u8>::with_capacity(1);
            match builtins::socket::recv(descriptor, &mut bytes, 1, false)
                .await?
            {
                0 => Ok(()),
                _ => Err(ErrorKind::InvalidData.into()),
            }
        }
        .fuse();
        let serving = connections.next().fuse();
        let answer = {
            futures::pin_mut!(stopped, serving);
            futures::select! {
                value = stopped => value,
                value = serving => {
                    let closed = lifetime.take().unwrap().close().await;
                    let _ = stopped.await;
                    value.and(closed)
                },
            }
        };
        let closed = connections.close().await;
        let released = match lifetime {
            Some(lifetime) => lifetime.close().await,
            None => Ok(()),
        };
        answer.and(closed).and(released)
    };
    // 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // The task that bound the listener also submits and consumes accepts.
    let (stopped, served) = futures::join!(stopping, work);
    stopped.and(served)
}

async fn execute(handle: HttpHandle) -> Result<HttpResponse> {
    if *handle.method() != HttpMethod::GET
        || handle.get_header_first("Origin").is_some()
    {
        return handle.response(403).await?.body(&[]).await;
    }
    let fd = handle.as_raw_fd();
    let websocket = handle.upgrade_ws().await?;
    let result = async {
        let mut client = Client::accepted(fd);
        let mut owner = Channel::new(&mut client);
        let request = owner.recv::<Request>().await?;
        let answer = command::execute(&mut owner, request).await;
        owner.send(&Message::Done(Reply::from(answer))).await
    }
    .await;
    let closed = websocket.close().await;
    result?;
    closed
}

async fn address() -> Result<SocketAddr> {
    let mut bytes = [0; 2];
    builtins::clock::fill_random(&mut bytes).await?;
    let port = PORT_START | (u16::from_le_bytes(bytes) & PORT_MASK);
    Ok(([127, 0, 0, 1], port).into())
}

async fn bind() -> Result<(OwnedFd, SocketAddr)> {
    for _ in 0..BIND_ATTEMPTS {
        let address = address().await?;
        match builtins::socket::bind_tcp(address).await {
            Ok(socket) => return Ok((socket, address)),
            Err(error) if *error.kind() == ErrorKind::AddrInUse => (),
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::AddrInUse.into())
}

async fn bind_http() -> Result<(HttpServer<StaticHttpRouter>, u16)> {
    for _ in 0..BIND_ATTEMPTS {
        let address = address().await?;
        match HttpServer::bind(address, BACKLOG).await {
            Ok(server) => return Ok((server, address.port())),
            Err(error) if *error.kind() == ErrorKind::AddrInUse => (),
            Err(error) => return Err(error),
        }
    }
    Err(ErrorKind::AddrInUse.into())
}
