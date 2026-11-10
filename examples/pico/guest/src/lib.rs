//! A board status page served by a PolyASM guest: board facts, a Linux
//! overview and an LED blink, over HTTP.
//!
//! The address to listen on arrives on standard input. The page and the
//! build facts come from the wasm-direct-fs store under the working
//! directory, which takes in `assets/` and answers both files once at start;
//! the kernel and LED files stay in place and wasm-direct-fs reads and
//! writes them there.

#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    export,
    fd::{AsRawFd, OwnedFd, RawFd},
    future::yield_now,
    futures::{
        StreamExt, TryStreamExt,
        future::{Either, join_all, select, try_join_all},
        stream::FuturesUnordered,
    },
    print::STDIN,
    result::Result,
};
use wasm_direct_fs::{Filesystem, read_host, write_host};

use self::consts::{
    ADDRESS_CHUNK, ASSETS, BLINK_CYCLES, BLINK_PHASE, BUILD, CONNECTIONS,
    CPUINFO, HEADER_CHUNK, HEADER_LIMIT, INDEX, LED_BRIGHTNESS,
    LED_MAX_BRIGHTNESS, LED_TRIGGER, LINK_SPEED, LINUX, MEMINFO, OSRELEASE,
    STORE_ROOT, UPTIME,
};

mod consts;

/// Whether a blink holds the LED.
static LED_BUSY: AtomicBool = AtomicBool::new(false);

/// Releases the LED on drop.
struct LedLock;

impl Drop for LedLock {
    fn drop(&mut self) {
        LED_BUSY.store(false, Ordering::Release);
    }
}

/// The page and the build facts the store answers at start.
struct Assets {
    /// The board page.
    page: Vec<u8>,
    /// The build facts as JSON.
    build: Vec<u8>,
}

/// Answers the error of a malformed input.
fn input_error() -> Error {
    Error::from_kind(ErrorKind::InvalidData)
}

/// Answers a byte count as the 64-bit count the builtins take.
fn wide(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Reads the text file `path` in place, up to `limit` bytes.
async fn read_text((path, limit): (&str, u64)) -> Result<String> {
    String::from_utf8(read_host(path, limit).await?).map_err(|_| input_error())
}

/// Reads the text files of `files` side by side, each up to its limit.
async fn read_texts<const N: usize>(
    files: [(&str, u64); N],
) -> Result<[String; N]> {
    try_join_all(files.map(read_text))
        .await?
        .try_into()
        .map_err(|_| input_error())
}

/// Quotes `value` as a JSON string.
fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Answers the active trigger of the LED trigger list `triggers`.
fn active(triggers: &str) -> Result<&str> {
    triggers
        .split_whitespace()
        .find_map(|s| s.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .ok_or_else(input_error)
}

/// Answers the `/proc/meminfo` field `name` in KiB.
fn memory_kb(content: &str, name: &str) -> Result<u64> {
    content
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key == name {
                value.split_whitespace().next()?.parse().ok()
            } else {
                None
            }
        })
        .ok_or_else(input_error)
}

/// Answers the board status as JSON, with the address the page listens on.
async fn status(address: SocketAddr) -> Result<String> {
    let [cpu, memory, uptime, kernel, speed, triggers] = read_texts([
        CPUINFO,
        MEMINFO,
        UPTIME,
        OSRELEASE,
        LINK_SPEED,
        LED_TRIGGER,
    ])
    .await?;
    let cores = cpu
        .lines()
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim() == "processor")
        })
        .count();
    let uptime: f64 = uptime
        .split_whitespace()
        .next()
        .ok_or_else(input_error)?
        .parse()
        .map_err(|_| input_error())?;
    let speed: i32 = speed.trim().parse().map_err(|_| input_error())?;
    Ok(format!(
        "{{\"server\":\"polyasm\",\"cpu_cores\":{},\"mem_total_kb\":{},\"mem_available_kb\":{},\"uptime_seconds\":{},\"kernel\":{},\"ip_address\":{},\"link_speed_mbps\":{},\"led_trigger\":{}}}",
        cores,
        memory_kb(&memory, "MemTotal")?,
        memory_kb(&memory, "MemAvailable")?,
        uptime,
        json_string(kernel.trim()),
        json_string(&address.ip().to_string()),
        speed,
        json_string(active(&triggers)?)
    ))
}

/// Answers a Linux overview of the board as JSON, every file read side by
/// side and `null` for a file the kernel holds back.
async fn linux() -> String {
    let texts = join_all(LINUX.map(|(_, file)| read_text(file))).await;
    let mut body = String::from("{");
    for (index, ((name, _), text)) in LINUX.iter().zip(texts).enumerate() {
        if index > 0 {
            body.push(',');
        }
        body.push_str(&json_string(name));
        body.push(':');
        match text {
            Ok(text) => body.push_str(&json_string(text.trim())),
            Err(_) => body.push_str("null"),
        }
    }
    body.push('}');
    body
}

/// Blinks the LED and restores its trigger and brightness.
async fn blink() -> Result<String> {
    let [triggers, brightness, maximum] =
        read_texts([LED_TRIGGER, LED_BRIGHTNESS, LED_MAX_BRIGHTNESS]).await?;
    let original = active(&triggers)?;
    let blinked: Result<()> = async {
        write_host(LED_TRIGGER.0, b"none").await?;
        for _cycle in 0..BLINK_CYCLES {
            for level in [maximum.trim().as_bytes(), b"0".as_slice()] {
                write_host(LED_BRIGHTNESS.0, level).await?;
                builtins::time::sleep(BLINK_PHASE).await?;
                yield_now().await;
            }
        }
        Ok(())
    }
    .await;
    let restored_brightness =
        write_host(LED_BRIGHTNESS.0, brightness.trim().as_bytes()).await;
    let restored_trigger = write_host(LED_TRIGGER.0, original.as_bytes()).await;
    blinked?;
    restored_brightness?;
    restored_trigger?;
    Ok(format!(
        "{{\"ok\":true,\"cycles\":{BLINK_CYCLES},\"restored_trigger\":{}}}",
        json_string(original)
    ))
}

/// Writes one complete HTTP response in one send.
async fn reply(
    fd: RawFd,
    code: u16,
    kind: &str,
    body: &[u8],
    allow: Option<&str>,
) -> Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let allow = allow
        .map(|value| format!("Allow: {value}\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nServer: pico-polyasm\r\nConnection: close\r\n{allow}\r\n",
        body.len()
    );
    let mut response = header.into_bytes();
    response.extend_from_slice(body);
    builtins::socket::send_exact(response.as_slice(), fd).await
}

/// Writes one complete JSON response in one send.
async fn json(fd: RawFd, code: u16, body: &[u8]) -> Result<()> {
    reply(fd, code, "application/json", body, None).await
}

/// Answers one HTTP request; the page and the build facts come from
/// `assets`.
async fn handle(
    fd: RawFd,
    request: &str,
    address: SocketAddr,
    assets: &Assets,
) -> Result<()> {
    let mut lines = request.split("\r\n");
    let mut words = lines.next().ok_or_else(input_error)?.split(' ');
    let method = words.next().ok_or_else(input_error)?;
    let path = words.next().ok_or_else(input_error)?;
    let protocol = words.next().ok_or_else(input_error)?;
    if words.next().is_some() || !matches!(protocol, "HTTP/1.0" | "HTTP/1.1") {
        return json(
            fd,
            400,
            br#"{"ok":false,"error":"Malformed HTTP request"}"#,
        )
        .await;
    }
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return json(
                fd,
                400,
                br#"{"ok":false,"error":"Malformed HTTP header"}"#,
            )
            .await;
        };
        if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length")
                && value.trim() != "0")
        {
            return json(
                fd,
                400,
                br#"{"ok":false,"error":"Request body exceeds budget"}"#,
            )
            .await;
        }
    }
    let Some(endpoint) = Endpoint::of(path) else {
        return json(fd, 404, br#"{"ok":false,"error":"Unknown endpoint"}"#)
            .await;
    };
    let expected = endpoint.method();
    if method != expected {
        return reply(
            fd,
            405,
            "application/json",
            br#"{"ok":false,"error":"Use the method the Allow header names"}"#,
            Some(expected),
        )
        .await;
    }
    let result = match endpoint {
        Endpoint::Page => {
            return reply(
                fd,
                200,
                "text/html; charset=utf-8",
                &assets.page,
                None,
            )
            .await;
        }
        Endpoint::Health => {
            return json(fd, 200, br#"{"ok":true,"server":"polyasm"}"#).await;
        }
        Endpoint::Build => return json(fd, 200, &assets.build).await,
        Endpoint::Linux => Ok(linux().await),
        Endpoint::Blink => {
            if LED_BUSY
                .compare_exchange(
                    false,
                    true,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return json(fd, 409, br#"{"ok":false,"error":"LED is busy"}"#)
                    .await;
            }
            let _lock = LedLock;
            blink().await
        }
        Endpoint::Status => status(address).await,
    };
    match result {
        Ok(body) => json(fd, 200, body.as_bytes()).await,
        Err(error) => {
            let body = format!(
                "{{\"ok\":false,\"error\":{}}}",
                json_string(&format!("{error}"))
            );
            json(fd, 500, body.as_bytes()).await
        }
    }
}

/// Reads one HTTP request header from `fd` and answers it.
async fn receive(
    fd: RawFd,
    address: SocketAddr,
    assets: &Assets,
) -> Result<()> {
    let mut bytes = Vec::new();
    loop {
        if bytes.len() == HEADER_LIMIT {
            return json(
                fd,
                431,
                br#"{"ok":false,"error":"HTTP header exceeds budget"}"#,
            )
            .await;
        }
        let count = wide((HEADER_LIMIT - bytes.len()).min(HEADER_CHUNK));
        if builtins::socket::recv(fd, &mut bytes, count, true).await? == 0 {
            return Ok(());
        }
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n")
        {
            if end + 4 != bytes.len() {
                return json(
                    fd,
                    400,
                    br#"{"ok":false,"error":"Request body exceeds budget"}"#,
                )
                .await;
            }
            let request =
                core::str::from_utf8(&bytes).map_err(|_| input_error())?;
            return handle(fd, request, address, assets).await;
        }
    }
}

/// Serves one connection and closes it.
async fn connection(
    fd: OwnedFd,
    address: SocketAddr,
    assets: &Assets,
) -> Result<()> {
    let result = receive(fd.as_raw_fd(), address, assets).await;
    let closed = fd.close().await;
    closed?;
    result
}

/// The address standard input names, read to its end.
async fn listen_address() -> Result<SocketAddr> {
    let mut bytes = Vec::new();
    while builtins::pipe::read(
        STDIN.as_raw_fd(),
        &mut bytes,
        ADDRESS_CHUNK,
        false,
    )
    .await?
        > 0
    {}
    let text = String::from_utf8(bytes).map_err(|_| input_error())?;
    Ok(text.trim().parse()?)
}

/// Serves the board page on the address standard input names,
/// [`CONNECTIONS`] connections at a time, after the store takes in
/// `assets/`.
#[export]
pub async fn serve() -> Result<()> {
    let address = listen_address().await?;
    let store = Filesystem::new(STORE_ROOT);
    store.import(ASSETS, ASSETS, &[], false).await?;
    let assets = Assets {
        page: store.read(INDEX).await?,
        build: store.read(BUILD).await?,
    };
    let listener = builtins::socket::bind_tcp(address).await?;
    builtins::socket::listen(
        listener.as_raw_fd(),
        i32::try_from(CONNECTIONS).unwrap_or(i32::MAX),
    )
    .await?;
    let mut accepted =
        builtins::socket_stream::accept_multishot(listener.as_raw_fd()).await?;
    let mut pending = FuturesUnordered::new();
    loop {
        if pending.is_empty() {
            match accepted.try_next().await? {
                Some(fd) => pending.push(connection(fd, address, &assets)),
                None => break,
            }
        } else if pending.len() == CONNECTIONS {
            if let Some(Err(error)) = pending.next().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to serve a connection: {error}"
                );
            }
        } else {
            match select(accepted.try_next(), pending.next()).await {
                Either::Left((fd, _)) => match fd? {
                    Some(fd) => pending.push(connection(fd, address, &assets)),
                    None => break,
                },
                Either::Right((Some(Err(error)), _)) => {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to serve a connection: {error}"
                    );
                }
                Either::Right(_) => (),
            }
        }
    }
    while let Some(served) = pending.next().await {
        if let Err(error) = served {
            ::wasm_direct_core::tracing::warn!(
                "failed to serve a connection: {error}"
            );
        }
    }
    listener.close().await
}

/// An endpoint of the server.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Endpoint {
    Page,
    Health,
    Build,
    Status,
    Linux,
    Blink,
}

impl Endpoint {
    /// The endpoint `path` names.
    fn of(path: &str) -> Option<Self> {
        match path {
            "/" => Some(Self::Page),
            "/health" => Some(Self::Health),
            "/build.json" => Some(Self::Build),
            "/cgi-bin/status" => Some(Self::Status),
            "/cgi-bin/linux" => Some(Self::Linux),
            "/cgi-bin/blink" => Some(Self::Blink),
            _ => None,
        }
    }

    /// The method the endpoint takes.
    const fn method(self) -> &'static str {
        match self {
            Self::Page
            | Self::Health
            | Self::Build
            | Self::Status
            | Self::Linux => "GET",
            Self::Blink => "POST",
        }
    }
}
