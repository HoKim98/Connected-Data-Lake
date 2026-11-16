//! VS Code submits HTTP operations to the existing controller through eDMA.

mod consts;

use napi::{
    Env, Status, Task,
    bindgen_prelude::{AsyncTask, Buffer},
    threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use napi_derive::napi;
use serde_json::{Value, json};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    default::TryDefault,
    error::{Error, ErrorKind, bail},
    fd::RawFd,
    fs,
    futures::{FutureExt, select},
    path::PathBuf,
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_tls::Request;

pub(crate) use consts::CONSOLE_ORIGIN;

// 교시: "로컬이든 원격이든 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야
// 한다."
pub struct RequestTask {
    base: String,
    token: String,
    path: String,
    method: String,
    body: String,
}

impl Task for RequestTask {
    type JsValue = String;
    type Output = String;

    fn compute(&mut self) -> napi::Result<String> {
        wasm_direct_core::try_block_on(async {
            let result = request(
                &format!("{}{}", self.base, self.path),
                &self.method,
                &self.token,
                consts::JSON,
                self.body.as_bytes(),
            )
            .await?;
            Ok(result.to_string())
        })
        .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, output: String) -> napi::Result<String> {
        Ok(output)
    }
}

#[napi]
pub fn controller_request(
    base: String,
    token: String,
    path: String,
    method: String,
    body: String,
) -> AsyncTask<RequestTask> {
    AsyncTask::new(RequestTask {
        base,
        token,
        path,
        method,
        body,
    })
}

pub struct Discovery;

impl Task for Discovery {
    type JsValue = String;
    type Output = String;

    fn compute(&mut self) -> napi::Result<String> {
        wasm_direct_core::try_block_on(async {
            let config = configuration().await?;
            let (base, info) = discover(&config).await?;
            Ok(json!({"base":base,"info":info}).to_string())
        })
        .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, output: String) -> napi::Result<String> {
        Ok(output)
    }
}

#[napi]
pub fn discover_controller() -> AsyncTask<Discovery> {
    AsyncTask::new(Discovery)
}
// 교시: "vscode 에 최적화된 콘솔 재구현을 사용하는 것을 원칙으로 하고"
pub struct Asset {
    path: String,
}

impl Task for Asset {
    type JsValue = String;
    type Output = String;

    fn compute(&mut self) -> napi::Result<String> {
        wasm_direct_core::try_block_on(async {
            let path = PathBuf::try_from(self.path.replace('\\', "/"))?;
            fs::read_to_string(&path).await
        })
        .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, output: String) -> napi::Result<String> {
        Ok(output)
    }
}

#[napi]
pub fn console_asset(path: String) -> AsyncTask<Asset> {
    AsyncTask::new(Asset { path })
}

pub(super) async fn request(
    url: &str,
    method: &str,
    token: &str,
    content_type: &str,
    body: &[u8],
) -> Result<Value> {
    let authorization = format!("Bearer {token}");
    // 교시: "사용자는 console.mobilex.kr 링크로 접속해서는 로그인할 수 없고,
    // 로그인 기능 자체가 없어야 한다. 오직 로컬 컨트롤러 제어만 가능하다."
    // The loopback controller admits the console origin as its local user.
    let mut headers = vec![
        ("Content-Type", content_type),
        (consts::ORIGIN, consts::CONSOLE_ORIGIN),
    ];
    if !token.is_empty() {
        headers.push(("Authorization", authorization.as_str()));
    }
    let response = wasm_direct_tls::request(Request {
        method,
        url,
        headers: &headers,
        body,
    })
    .await?;
    let value: Value = serde_json::from_slice(&response.body)?;
    if !(consts::OK..consts::SUCCESS_END).contains(&response.status) {
        bail!(
            InvalidData,
            "{} (HTTP {})",
            value["error_description"]
                .as_str()
                .or_else(|| value["error"].as_str())
                .unwrap_or(url),
            response.status
        );
    }
    Ok(value)
}

async fn configuration() -> Result<Value> {
    request(consts::CONFIGURATION, consts::GET, "", consts::JSON, &[]).await
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가
// 없어야 한다." Use the same published local controller origins for both
// discovery and login.
async fn discover(config: &Value) -> Result<(String, Value)> {
    let origins = config[consts::CONTROLLER_ORIGINS]
        .as_array()
        .ok_or(ErrorKind::InvalidData)?;
    // 교시: "로컬 컨트롤러가 있으면 이를 항상 우선한다."
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    // The eDMA task owns each socket through completion in published order.
    let mut last_error = Error::from(ErrorKind::NotFound);
    for origin in origins {
        let Some(base) = origin.as_str() else {
            continue;
        };
        let result = request(
            &format!("{base}{}", consts::INFO),
            consts::GET,
            "",
            consts::JSON,
            &[],
        )
        .await;
        match result {
            Ok(info) if info[consts::CONTROLLER] == true => {
                return Ok((base.to_string(), info));
            }
            Ok(_) => {}
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn js_error(error: Error) -> napi::Error {
    napi::Error::from_reason(error.to_string())
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
// HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
type Media = ThreadsafeFunction<
    (Buffer, bool, DesktopReply),
    (),
    (Buffer, bool, DesktopReply),
    Status,
    false,
>;

// 교시: "해당 작업담당자 task 를 전용으로 만들어 작업을 비동기
// 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
#[napi]
pub struct DesktopReply {
    runtime: RuntimeBuilder,
    replies: TypedTx<String, RawFd>,
}

#[napi]
impl DesktopReply {
    #[napi]
    pub fn send(&self, commands: String) -> AsyncTask<DesktopInput> {
        AsyncTask::new(DesktopInput {
            runtime: self.runtime.clone(),
            replies: self.replies.detach(),
            commands,
        })
    }
}

pub struct DesktopInput {
    runtime: RuntimeBuilder,
    replies: TypedTx<String, RawFd>,
    commands: String,
}

impl Task for DesktopInput {
    type JsValue = ();
    type Output = ();

    fn compute(&mut self) -> napi::Result<()> {
        self.runtime
            .clone()
            .try_block_on(
                self.replies.send(core::mem::take(&mut self.commands)),
            )
            .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, _: ()) -> napi::Result<()> {
        Ok(())
    }
}

pub struct DesktopStream {
    url: String,
    authentication: String,
    media: Media,
}

impl Task for DesktopStream {
    type JsValue = ();
    type Output = ();

    fn compute(&mut self) -> napi::Result<()> {
        let runtime = RuntimeBuilder::try_default().map_err(js_error)?;
        runtime
            .clone()
            .try_block_on(desktop(self, &runtime))
            .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, _: ()) -> napi::Result<()> {
        Ok(())
    }
}

#[napi]
pub fn desktop_stream(
    url: String,
    authentication: String,
    media: Media,
) -> AsyncTask<DesktopStream> {
    AsyncTask::new(DesktopStream {
        url,
        authentication,
        media,
    })
}

async fn desktop(
    stream: &DesktopStream,
    runtime: &RuntimeBuilder,
) -> Result<()> {
    // 교시: "오직 로컬 컨트롤러 제어만 가능하다."
    let mut socket = wasm_direct_tls::websocket::Client::connect_with_headers(
        &stream.url,
        None,
        &[(consts::ORIGIN, consts::CONSOLE_ORIGIN)],
    )
    .await?;
    let requests =
        builtins::pipe::pipe2::<String>(consts::STREAM_QUEUE).await?;
    let frames = builtins::pipe::pipe2::<String>(consts::QUEUE).await?;
    let inputs = builtins::pipe::pipe2::<String>(consts::QUEUE).await?;
    let result = {
        let (mut receiver, sender) = socket.split();
        sender.send(true, stream.authentication.as_bytes()).await?;
        // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
        let outgoing = async {
            loop {
                let value = requests.rx.next().await?;
                let commands: Option<Vec<Value>> =
                    serde_json::from_str(&value)?;
                let Some(commands) = commands else {
                    return Ok::<(), Error>(());
                };
                for command in commands {
                    sender.send(true, command.to_string().as_bytes()).await?;
                }
            }
        }
        .fuse();
        let incoming = async {
            while let Some(message) = receiver.recv().await? {
                let commands = desktop_callback(
                    stream,
                    runtime,
                    &frames.tx,
                    &frames.rx,
                    message.bytes.into(),
                    message.text,
                )
                .await?;
                requests.tx.send(commands).await?;
            }
            Ok::<(), Error>(())
        }
        .fuse();
        let input = async {
            loop {
                builtins::time::sleep(consts::INPUT_INTERVAL).await?;
                let commands = desktop_callback(
                    stream,
                    runtime,
                    &inputs.tx,
                    &inputs.rx,
                    Vec::new().into(),
                    false,
                )
                .await?;
                let closed = commands == "null";
                requests.tx.send(commands).await?;
                if closed {
                    return Ok::<(), Error>(());
                }
            }
        }
        .fuse();
        wasm_direct_core::futures::pin_mut!(outgoing, incoming, input);
        select! {
            result = outgoing => result,
            result = incoming => result,
            result = input => result,
        }
    };
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    let frame_read = frames.rx.close().await;
    let frame_write = frames.tx.close().await;
    let input_read = inputs.rx.close().await;
    let input_write = inputs.tx.close().await;
    let closed = socket.close().await;
    result
        .and(read)
        .and(write)
        .and(frame_read)
        .and(frame_write)
        .and(input_read)
        .and(input_write)
        .and(closed)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn desktop_callback(
    stream: &DesktopStream,
    runtime: &RuntimeBuilder,
    replies: &TypedTx<String>,
    receiver: &TypedRx<String>,
    bytes: Buffer,
    text: bool,
) -> Result<String> {
    let status = stream.media.call(
        (
            bytes,
            text,
            DesktopReply {
                runtime: runtime.clone(),
                replies: replies.detach(),
            },
        ),
        ThreadsafeFunctionCallMode::NonBlocking,
    );
    if status != Status::Ok {
        return Err(ErrorKind::ConnectionAborted.into());
    }
    receiver.next().await
}
