//! One resident task owns the lifecycle's bounded plain diagnostic file.
//!
//! 교시: "로그 파일은 실행 시 1개가 자동 생성되며, 생애주기와
//! 함께해야 하며, plain 으로 저장해야 하고, 용량이 MiB 로 가는
//! 일이 없어야 하며, 오류 등 중요 진단 정보만 포함해야 한다."
//! 교시: "최대 로그 파일 수인 5개 등 일체 설정값은 JSON 단일 파일에서
//! 수정가능하고, 다음 컨트롤러 시작 시 반영된다."
mod consts;

use crate::task::LocalJoinHandle;
use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use core::{
    fmt::{self, Write},
    net::SocketAddr,
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::RawFd,
    fs::{File, FileOptions},
    futures::TryStreamExt,
    path::{Path, PathBuf},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_http::HttpClient;

pub(crate) use consts::PATH as DIAGNOSTIC_PATH;
use consts::*;

#[derive(Copy, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticLevel {
    #[default]
    Warn,
    Error,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DiagnosticOptions {
    pub max_files: usize,
    pub max_bytes: usize,
    pub filter: DiagnosticLevel,
}

impl Default for DiagnosticOptions {
    fn default() -> Self {
        Self {
            max_files: FILES,
            max_bytes: BYTES,
            filter: DiagnosticLevel::Warn,
        }
    }
}

impl DiagnosticOptions {
    pub fn check(&self) -> Result<()> {
        if self.max_files == 0
            || self.max_bytes == 0
            || self.max_bytes >= BYTE_CEILING
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Diagnostics {
    destination: Destination,
}

#[derive(Clone)]
enum Destination {
    Local(TypedTx<Command, RawFd>),
    Remote(SocketAddr),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiagnosticRecord {
    pub level: DiagnosticLevel,
    pub message: String,
}

enum Command {
    Write(DiagnosticLevel, String, TypedTx<Result<()>>),
    Close(TypedTx<Result<()>>),
}

struct Text {
    value: String,
    limit: usize,
}

impl fmt::Write for Text {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        for character in value.chars() {
            let character = if character.is_control() {
                CONTROL_CHARACTER
            } else {
                character
            };
            if self.value.len() + character.len_utf8() > self.limit {
                break;
            }
            self.value.push(character);
        }
        Ok(())
    }
}

impl Diagnostics {
    pub(crate) async fn open(
        directory: &Path,
        options: DiagnosticOptions,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        options.check()?;
        let directory = directory.to_path_buf().join(DIRECTORY);
        builtins::fs::mkdir(&directory, DIRECTORY_MODE, true).await?;
        let stamp = builtins::clock::wall_clock_now().await?.as_microsecond();
        let mut token = [0u8; TOKEN_BYTES];
        builtins::clock::fill_random(&mut token).await?;
        let name = format!(
            "{PREFIX}{stamp:0STAMP_DIGITS$}-{}{SUFFIX}",
            wasm_direct_fs::hex(&token),
        );
        retain(&directory, options.max_files - 1).await?;
        let path = directory.join(&name);
        File::create(&path, false).await?.close().await?;
        let owned_path = path.clone();
        let opening = crate::task::owner(COMMANDS, move |commands| {
            run(owned_path, options, commands)
        });
        // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를
        // 구성해 처리해야 한다."
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        // Before publication, this task alone owns the diagnostic path.
        // Preserve a stalled or failed queue admission in that same file.
        let opened = cfg_select! {
            windows => {{
                use core::{pin::pin, time::Duration};
                use wasm_direct_core::futures::future::{Either, select};

                let opening = pin!(opening);
                let deadline = pin!(crate::time::delay(Duration::from_secs(
                    crate::consts::REQUEST_WAIT_SECONDS,
                )));
                match select(opening, deadline).await {
                    Either::Left((result, _)) => result,
                    Either::Right((_, opening)) => {
                        let records = VecDeque::from([format!(
                            "{LABEL_ERROR} diagnostic owner awaiting command queue{RECORD_END}"
                        )]);
                        let _ = persist(&path, &records).await;
                        opening.await
                    }
                }
            }}
            _ => opening.await,
        };
        let (commands, work) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                let records = VecDeque::from([format!(
                    "{LABEL_ERROR} diagnostic owner initialization: {error}{RECORD_END}"
                )]);
                let _ = persist(&path, &records).await;
                return Err(error);
            }
        };
        let owner = Self {
            destination: Destination::Local(commands),
        };
        Ok((owner, work))
    }

    async fn submit(
        &self,
        command: impl FnOnce(TypedTx<Result<()>>) -> Command,
    ) -> Result<()> {
        let Destination::Local(commands) = &self.destination else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let reply = builtins::pipe::pipe2(REPLIES).await?;
        let answer = match commands.send(command(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }

    pub async fn write(
        &self,
        level: DiagnosticLevel,
        message: impl fmt::Display,
    ) -> Result<()> {
        let mut text = Text {
            value: String::new(),
            limit: RECORD_BYTES,
        };
        let _ = write!(text, "{message}");
        match &self.destination {
            Destination::Local(_) => {
                self.submit(|reply| Command::Write(level, text.value, reply))
                    .await
            }
            Destination::Remote(address) => {
                transmit(
                    *address,
                    DiagnosticRecord {
                        level,
                        message: text.value,
                    },
                )
                .await
            }
        }
    }

    // Children submit to the resident's writer.
    pub(crate) fn remote(address: SocketAddr) -> Self {
        Self {
            destination: Destination::Remote(address),
        }
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.submit(Command::Close).await
    }
}

async fn transmit(address: SocketAddr, record: DiagnosticRecord) -> Result<()> {
    let mut client = HttpClient::connect(address).await?;
    let result = async {
        let mut request = client.post(PATH);
        request.header(HEADER_HOST, &address.to_string())?;
        request.header(HEADER_CONTENT_TYPE, CONTENT_TYPE)?;
        let response = request
            .body(&serde_json::to_vec(&record)?)
            .await?
            .response()
            .await?;
        let status = response.status();
        let _ = response.body().await?;
        if status != HTTP_COMPLETE {
            return Err(ErrorKind::ConnectionAborted.into());
        }
        Ok(())
    }
    .await;
    let closed = client.close().await;
    result.and(closed)
}

async fn retain(directory: &PathBuf, count: usize) -> Result<()> {
    let mut names = Vec::new();
    let mut listing = builtins::fs_stream::listdir(directory).await?;
    while let Some(entry) = listing.try_next().await? {
        if !entry.is_file() {
            continue;
        }
        let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
        let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
        let Some(identity) = name
            .strip_prefix(PREFIX)
            .and_then(|name| name.strip_suffix(SUFFIX))
        else {
            continue;
        };
        let Some((stamp, token)) = identity.split_once('-') else {
            continue;
        };
        if stamp.len() == STAMP_DIGITS
            && stamp.bytes().all(|byte| byte.is_ascii_digit())
            && token.len() == TOKEN_DIGITS
            && token.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            names.push(String::from(name));
        }
    }
    names.sort_unstable();
    for name in names.iter().take(names.len().saturating_sub(count)) {
        builtins::fs::unlink(&directory.join(name)).await?;
    }
    Ok(())
}

async fn complete(reply: TypedTx<Result<()>>, answer: Result<()>) {
    let _ = reply.send(answer).await;
    let _ = reply.close().await;
}

async fn run(
    path: PathBuf,
    options: DiagnosticOptions,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut records = VecDeque::<String>::new();
    let mut size = 0;
    // 교시: "로그 파일은 실행 시 1개가 자동 생성되며, 생애주기와 함께해야
    // 하며"
    // The owner holds its one log file from its start to its close, so each
    // record costs its write submissions alone.
    let file =
        match File::open(&path, FileOptions::default().write_only()).await {
            Ok(file) => file,
            Err(error) => {
                let read = commands.rx.close().await;
                let write = commands.tx.close().await;
                return read.and(write).and(Err(error));
            }
        };
    let mut length = file.metadata.size as usize;
    let result = async {
        loop {
            match commands.rx.next().await? {
                Command::Write(level, message, reply) => {
                    if matches!(options.filter, DiagnosticLevel::Error)
                        && matches!(level, DiagnosticLevel::Warn)
                    {
                        complete(reply, Ok(())).await;
                        continue;
                    }
                    let label = match level {
                        DiagnosticLevel::Warn => LABEL_WARN,
                        DiagnosticLevel::Error => LABEL_ERROR,
                    };
                    let stamp = match builtins::clock::wall_clock_now().await {
                        Ok(stamp) => stamp,
                        Err(error) => {
                            complete(reply, Err(error)).await;
                            continue;
                        }
                    };
                    let mut text = Text {
                        value: String::new(),
                        limit: options.max_bytes.saturating_sub(1),
                    };
                    let _ = write!(text, "{stamp} {label} {message}");
                    text.value.push(RECORD_END);
                    while size + text.value.len() > options.max_bytes {
                        if let Some(retired) = records.pop_front() {
                            size -= retired.len();
                        }
                    }
                    size += text.value.len();
                    records.push_back(text.value);
                    let answer = store(&file, &records, &mut length).await;
                    complete(reply, answer).await;
                }
                Command::Close(reply) => {
                    complete(reply, Ok(())).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    let closed = file.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(closed).and(read).and(write)
}

async fn persist(path: &Path, records: &VecDeque<String>) -> Result<()> {
    let file = File::open(path, FileOptions::default().write_only()).await?;
    let mut length = file.metadata.size as usize;
    let result = store(&file, records, &mut length).await;
    result.and(file.close().await)
}

async fn store(
    file: &File,
    records: &VecDeque<String>,
    length: &mut usize,
) -> Result<()> {
    // 교시: "느긋할 땐 자원을 절약하고 바쁠 땐 DPDK 가 되는"
    // One buffer carries every record and the padding over the earlier
    // length, so each record costs one write submission.
    let mut buffer = Vec::new();
    for record in records {
        buffer.extend_from_slice(record.as_bytes());
    }
    if buffer.len() < *length {
        buffer.resize(*length, PADDING_BYTE);
    }
    *length = buffer.len();
    let mut offset = 0;
    let mut bytes = buffer.as_slice();
    while !bytes.is_empty() {
        let written = file.write_to(offset, bytes).await? as usize;
        if written == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        offset += written as i64;
        bytes = &bytes[written..];
    }
    file.flush().await
}
