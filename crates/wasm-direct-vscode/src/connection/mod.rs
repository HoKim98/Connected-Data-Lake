//! VS Code submits HTTP operations to the existing controller through eDMA.

mod consts;
mod listener;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use napi::{
    Env, Status, Task,
    bindgen_prelude::{AsyncTask, Buffer},
    threadsafe_function::{ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use napi_derive::napi;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    default::TryDefault,
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    fs,
    futures::{FutureExt, select},
    path::PathBuf,
    pipe::{TypedRx, TypedTx},
    result::Result,
};
use wasm_direct_http::{HttpRoutePattern, HttpServer};
use wasm_direct_tls::Request;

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

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다."
type Browser = ThreadsafeFunction<String, (), String, Status, false>;

pub struct SignIn {
    browser: Browser,
}

impl Task for SignIn {
    type JsValue = String;
    type Output = String;

    fn compute(&mut self) -> napi::Result<String> {
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        let mut stage = "runtime";
        wasm_direct_core::try_block_on(authorize(&self.browser, &mut stage))
            .map_err(|error| {
                napi::Error::from_reason(format!(
                    "Sign in ({stage}): {error:?}"
                ))
            })
    }

    fn resolve(&mut self, _: Env, output: String) -> napi::Result<String> {
        Ok(output)
    }
}

#[napi]
pub fn sign_in(browser: Browser) -> AsyncTask<SignIn> {
    AsyncTask::new(SignIn { browser })
}

pub struct Renewal {
    token: String,
}

impl Task for Renewal {
    type JsValue = String;
    type Output = String;

    fn compute(&mut self) -> napi::Result<String> {
        wasm_direct_core::try_block_on(async {
            let config = configuration().await?;
            let session = token(
                &config,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", self.token.as_str()),
                ],
            )
            .await?;
            Ok(session.to_string())
        })
        .map_err(js_error)
    }

    fn resolve(&mut self, _: Env, output: String) -> napi::Result<String> {
        Ok(output)
    }
}

#[napi]
pub fn renew_session(token: String) -> AsyncTask<Renewal> {
    AsyncTask::new(Renewal { token })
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
    let mut headers = vec![("Content-Type", content_type)];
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

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name]
        .as_str()
        .ok_or_else(|| ErrorKind::InvalidData.into())
}

async fn token(config: &Value, fields: &[(&str, &str)]) -> Result<Value> {
    let mut fields = fields.to_vec();
    fields.push(("client_id", consts::CLIENT));
    let body = serde_urlencoded::to_string(fields)
        .map_err(|_| ErrorKind::InvalidData)?;
    request(
        &format!("{}{}", field(config, "issuer")?, consts::TOKEN_PATH),
        consts::POST,
        "",
        consts::FORM,
        body.as_bytes(),
    )
    .await
}

#[derive(Deserialize)]
struct Callback {
    code: String,
    state: String,
}

async fn authorize(
    browser: &Browser,
    stage: &mut &'static str,
) -> Result<String> {
    *stage = "configuration";
    let config = configuration().await?;
    *stage = "PKCE";
    let mut verifier = [0; consts::PKCE_BYTES];
    let mut state = [0; consts::RANDOM_BYTES];
    let mut nonce = [0; consts::RANDOM_BYTES];
    builtins::clock::fill_random(&mut verifier).await?;
    builtins::clock::fill_random(&mut state).await?;
    builtins::clock::fill_random(&mut nonce).await?;
    let verifier = URL_SAFE_NO_PAD.encode(verifier);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = URL_SAFE_NO_PAD.encode(state);
    let nonce = URL_SAFE_NO_PAD.encode(nonce);
    // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
    // 예외는 없다."
    *stage = "callback bind";
    let socket = builtins::socket::bind_tcp(consts::LISTEN).await?;
    *stage = "callback address";
    let port = listener::port(socket.as_raw_fd() as usize).await?;
    let callback = format!(
        "{}:{port}{}",
        consts::CALLBACK_ORIGIN,
        consts::CALLBACK_PATH
    );
    *stage = "callback listener";
    let mut server: HttpServer = HttpServer::from_bound_socket(
        socket,
        consts::QUEUE,
        Default::default(),
    )
    .await?;
    let query = serde_urlencoded::to_string([
        ("client_id", consts::CLIENT),
        ("response_type", "code"),
        ("scope", "openid profile email"),
        ("redirect_uri", callback.as_str()),
        ("code_challenge_method", "S256"),
        ("code_challenge", challenge.as_str()),
        ("state", state.as_str()),
        ("nonce", nonce.as_str()),
    ])
    .map_err(|_| ErrorKind::InvalidData)?;
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    *stage = "callback queue";
    let completion = builtins::pipe::pipe2::<String>(consts::QUEUE).await?;
    let sender = completion.tx.detach();
    server.register(
        0,
        HttpRoutePattern::from_static(consts::CALLBACK_PATTERN),
        move || {
            let sender = sender.clone();
            let state = state.clone();
            Some(move |request: wasm_direct_http::HttpHandle| {
                let sender = sender.clone();
                let state = state.clone();
                async move {
                    let callback: Callback = serde_urlencoded::from_str(
                        request.query_str().unwrap_or_default(),
                    )
                    .map_err(|_| ErrorKind::InvalidData)?;
                    if callback.state != state {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    let response = request
                        .response(consts::OK)
                        .await?
                        .body(consts::CALLBACK_TEXT)
                        .await?;
                    sender.send(callback.code).await?;
                    Ok(response)
                }
            })
        },
    );
    *stage = "browser";
    let status = browser.call(
        format!("{}{}?{query}", field(&config, "issuer")?, consts::AUTH_PATH),
        ThreadsafeFunctionCallMode::NonBlocking,
    );
    if status != Status::Ok {
        server.close().await?;
        completion.rx.close().await?;
        completion.tx.close().await?;
        bail!(ConnectionAborted, "VS Code sign-in callback closed");
    }
    *stage = "authorization callback";
    let result = {
        let serving = server.try_loop_forever().fuse();
        let callback = completion.rx.next().fuse();
        wasm_direct_core::futures::pin_mut!(serving, callback);
        select! {
            answer = callback => answer,
            answer = serving => {
                answer?;
                Err(ErrorKind::ConnectionAborted.into())
            },
        }
    };
    *stage = "callback close";
    let closed = server.close().await;
    let read = completion.rx.close().await;
    let write = completion.tx.close().await;
    let code = result?;
    closed?;
    read?;
    write?;
    *stage = "token exchange";
    let session = token(
        &config,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", callback.as_str()),
        ],
    )
    .await?;
    *stage = "identity";
    let claims = field(&session, "id_token")?
        .split('.')
        .nth(1)
        .ok_or(ErrorKind::InvalidData)?;
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(claims)
            .map_err(|_| ErrorKind::InvalidData)?,
    )?;
    if claims["nonce"] != nonce
        || claims["iss"] != config["issuer"]
        || claims["aud"] != consts::CLIENT
    {
        return Err(ErrorKind::InvalidData.into());
    }
    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에
    // 등록된다. 이 정보는 로컬 컨트롤러에 있다."
    // Return the credentials before registration so a temporary controller
    // failure does not discard the new login or rotated refresh token.
    Ok(session.to_string())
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
    let mut socket =
        wasm_direct_tls::websocket::Client::connect(&stream.url).await?;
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
