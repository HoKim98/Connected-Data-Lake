//! A board status page served by a PolyASM guest: board facts, a Linux
//! overview and an LED blink, over HTTP.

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
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    export,
    fd::AsRawFd,
    fs::{File, FileOptions},
    future::yield_now,
    path::PathBuf,
    result::Result,
};
use wasm_direct_core::{
    fd::{OwnedFd, RawFd},
    futures::{
        StreamExt, TryStreamExt,
        future::{Either, select},
        stream::FuturesUnordered,
    },
};

use crate::consts::{BOARD_IP, LED};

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

/// Answers the error of a malformed input.
fn input_error() -> Error {
    Error::from_kind(ErrorKind::InvalidData)
}

/// Reads the text file at `path`, up to `limit` bytes.
async fn read_text(path: &str, limit: usize) -> Result<String> {
    let path: PathBuf = path.try_into()?;
    let file = File::open(&path, FileOptions::default().read_only()).await?;
    let mut bytes = Vec::new();
    let result = async {
        while bytes.len() < limit {
            let count = (limit - bytes.len()).min(4096) as u64;
            if builtins::pipe::read(file.as_raw_fd(), &mut bytes, count, false)
                .await?
                == 0
            {
                return String::from_utf8(bytes).map_err(|_| input_error());
            }
        }
        bail!(InvalidData, "file exceeds input budget")
    }
    .await;
    let closed = file.close().await;
    closed?;
    result
}

/// Writes `text` to the device file at `path` in one write.
async fn write_text(path: &str, text: &str) -> Result<()> {
    let path: PathBuf = path.try_into()?;
    let file = File::open(&path, FileOptions::default().write_only()).await?;
    let result = builtins::pipe::write(
        text.as_bytes(),
        file.as_raw_fd(),
        text.len() as u64,
        false,
    )
    .await;
    let closed = file.close().await;
    closed?;
    if result? != text.len() as u64 {
        bail!(InvalidData, "partial device write");
    }
    Ok(())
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
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Answers the active LED trigger.
async fn trigger() -> Result<String> {
    let text = read_text(&format!("{LED}/trigger"), 4096).await?;
    text.split_whitespace()
        .find_map(|s| s.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .map(ToString::to_string)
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

/// Answers the board status as JSON.
async fn status() -> Result<String> {
    let cpu = read_text("/proc/cpuinfo", 32768).await?;
    let cores = cpu
        .lines()
        .filter(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim() == "processor")
        })
        .count();
    let memory = read_text("/proc/meminfo", 16384).await?;
    let uptime_text = read_text("/proc/uptime", 256).await?;
    let uptime: f64 = uptime_text
        .split_whitespace()
        .next()
        .ok_or_else(input_error)?
        .parse()
        .map_err(|_| input_error())?;
    if !uptime.is_finite() || uptime < 0.0 {
        return Err(input_error());
    }
    let kernel = read_text("/proc/sys/kernel/osrelease", 256).await?;
    let speed: i32 = read_text("/sys/class/net/eth0/speed", 128)
        .await?
        .trim()
        .parse()
        .map_err(|_| input_error())?;
    let mode = trigger().await?;
    Ok(format!(
        "{{\"server\":\"polyasm\",\"cpu_cores\":{},\"mem_total_kb\":{},\"mem_available_kb\":{},\"uptime_seconds\":{},\"kernel\":{},\"ip_address\":{},\"link_speed_mbps\":{},\"led_trigger\":{}}}",
        cores,
        memory_kb(&memory, "MemTotal")?,
        memory_kb(&memory, "MemAvailable")?,
        uptime,
        json_string(kernel.trim()),
        json_string(BOARD_IP),
        speed,
        json_string(&mode)
    ))
}

/// Answers a Linux overview of the board as JSON.
async fn linux() -> Result<String> {
    let files = [
        ("cpuinfo", "/proc/cpuinfo", 32768),
        ("min_free_kbytes", "/proc/sys/vm/min_free_kbytes", 256),
        (
            "watermark_boost_factor",
            "/proc/sys/vm/watermark_boost_factor",
            256,
        ),
        ("process_cmdline", "/proc/self/cmdline", 16384),
        ("meminfo", "/proc/meminfo", 16384),
        ("process", "/proc/self/status", 16384),
        ("kernel_build", "/proc/version", 4096),
        ("hostname", "/proc/sys/kernel/hostname", 256),
        ("loadavg", "/proc/loadavg", 256),
        ("cmdline", "/proc/cmdline", 8192),
        ("mounts", "/proc/mounts", 32768),
        ("partitions", "/proc/partitions", 16384),
        ("filesystems", "/proc/filesystems", 16384),
        ("modules", "/proc/modules", 32768),
        ("os_release", "/etc/os-release", 8192),
        ("mac", "/sys/class/net/eth0/address", 128),
        ("duplex", "/sys/class/net/eth0/duplex", 128),
        ("mtu", "/sys/class/net/eth0/mtu", 128),
        ("carrier", "/sys/class/net/eth0/carrier", 128),
        ("rx_bytes", "/sys/class/net/eth0/statistics/rx_bytes", 128),
        ("tx_bytes", "/sys/class/net/eth0/statistics/tx_bytes", 128),
        (
            "rx_packets",
            "/sys/class/net/eth0/statistics/rx_packets",
            128,
        ),
        (
            "tx_packets",
            "/sys/class/net/eth0/statistics/tx_packets",
            128,
        ),
        ("rx_errors", "/sys/class/net/eth0/statistics/rx_errors", 128),
        ("tx_errors", "/sys/class/net/eth0/statistics/tx_errors", 128),
        (
            "rx_dropped",
            "/sys/class/net/eth0/statistics/rx_dropped",
            128,
        ),
        (
            "tx_dropped",
            "/sys/class/net/eth0/statistics/tx_dropped",
            128,
        ),
    ];
    let mut body = String::from("{");
    for (index, (name, path, budget)) in files.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        body.push_str(&json_string(name));
        body.push(':');
        match read_text(path, *budget).await {
            Ok(text) => body.push_str(&json_string(text.trim())),
            Err(_) => body.push_str("null"),
        }
    }
    body.push('}');
    Ok(body)
}

/// Blinks the LED five times and restores its trigger and brightness.
async fn blink() -> Result<String> {
    let original_trigger = trigger().await?;
    let brightness_path = format!("{LED}/brightness");
    let trigger_path = format!("{LED}/trigger");
    let original_brightness = read_text(&brightness_path, 128).await?;
    let maximum = read_text(&format!("{LED}/max_brightness"), 128).await?;
    let maximum = maximum.trim();
    let max_value: u32 = maximum.parse().map_err(|_| input_error())?;
    if max_value == 0 {
        return Err(input_error());
    }
    let result = async {
        write_text(&trigger_path, "none").await?;
        for _cycle in 1..=5 {
            write_text(&brightness_path, maximum).await?;
            if read_text(&brightness_path, 128).await?.trim() != maximum {
                return Err(input_error());
            }
            builtins::time::sleep(Duration::from_millis(500)).await?;
            yield_now().await;
            write_text(&brightness_path, "0").await?;
            if read_text(&brightness_path, 128).await?.trim() != "0" {
                return Err(input_error());
            }
            builtins::time::sleep(Duration::from_millis(500)).await?;
            yield_now().await;
        }
        Ok(())
    }
    .await;
    let restored_brightness =
        write_text(&brightness_path, original_brightness.trim()).await;
    let restored_trigger = write_text(&trigger_path, &original_trigger).await;
    result?;
    restored_brightness?;
    restored_trigger?;
    if trigger().await? != original_trigger {
        return Err(input_error());
    }
    Ok(format!(
        "{{\"ok\":true,\"cycles\":5,\"restored_trigger\":{}}}",
        json_string(&original_trigger)
    ))
}

/// Writes all of `bytes` to socket `fd`.
async fn send(fd: RawFd, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let count =
            builtins::socket::send(bytes, fd, bytes.len() as u64, false)
                .await?;
        if count == 0 {
            bail!(BrokenPipe, "connection closed during response");
        }
        bytes = &bytes[count as usize..];
    }
    Ok(())
}

/// Writes one complete HTTP response.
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
    send(fd, header.as_bytes()).await?;
    send(fd, body).await
}

/// Answers one HTTP request.
async fn handle(fd: RawFd, request: &str) -> Result<()> {
    let mut lines = request.split("\r\n");
    let mut words = lines.next().ok_or_else(input_error)?.split(' ');
    let method = words.next().ok_or_else(input_error)?;
    let path = words.next().ok_or_else(input_error)?;
    let protocol = words.next().ok_or_else(input_error)?;
    if words.next().is_some() || !matches!(protocol, "HTTP/1.0" | "HTTP/1.1") {
        return reply(
            fd,
            400,
            "application/json",
            br#"{"ok":false,"error":"Invalid HTTP request"}"#,
            None,
        )
        .await;
    }
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            return reply(
                fd,
                400,
                "application/json",
                br#"{"ok":false,"error":"Invalid HTTP header"}"#,
                None,
            )
            .await;
        };
        if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length")
                && value.trim() != "0")
        {
            return reply(
                fd,
                400,
                "application/json",
                br#"{"ok":false,"error":"Request body exceeds budget"}"#,
                None,
            )
            .await;
        }
    }
    let expected = match path {
        "/" | "/health" | "/build.json" | "/cgi-bin/status"
        | "/cgi-bin/linux" => "GET",
        "/cgi-bin/blink" => "POST",
        _ => {
            return reply(
                fd,
                404,
                "application/json",
                br#"{"ok":false,"error":"Unknown endpoint"}"#,
                None,
            )
            .await;
        }
    };
    if method != expected {
        return reply(
            fd,
            405,
            "application/json",
            br#"{"ok":false,"error":"Method not allowed"}"#,
            Some(expected),
        )
        .await;
    }
    if path == "/health" {
        return reply(
            fd,
            200,
            "application/json",
            br#"{"ok":true,"server":"polyasm"}"#,
            None,
        )
        .await;
    }
    if path == "/" {
        let page = read_text("assets/index.html", 65536).await?;
        return reply(
            fd,
            200,
            "text/html; charset=utf-8",
            page.as_bytes(),
            None,
        )
        .await;
    }
    let result = if path == "/build.json" {
        read_text("assets/build.json", 16384).await
    } else if path == "/cgi-bin/linux" {
        linux().await
    } else if path == "/cgi-bin/blink" {
        if LED_BUSY
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return reply(
                fd,
                409,
                "application/json",
                br#"{"ok":false,"error":"LED is busy"}"#,
                None,
            )
            .await;
        }
        let _lock = LedLock;
        blink().await
    } else {
        status().await
    };
    match result {
        Ok(body) => {
            reply(fd, 200, "application/json", body.as_bytes(), None).await
        }
        Err(error) => {
            let body = format!(
                "{{\"ok\":false,\"error\":{}}}",
                json_string(&format!("{error}"))
            );
            reply(fd, 500, "application/json", body.as_bytes(), None).await
        }
    }
}

/// Reads one HTTP request header from `fd` and answers it.
async fn receive(fd: RawFd) -> Result<()> {
    let mut bytes = Vec::new();
    loop {
        if bytes.len() == 4096 {
            return reply(
                fd,
                431,
                "application/json",
                br#"{"ok":false,"error":"HTTP header exceeds budget"}"#,
                None,
            )
            .await;
        }
        let count = (4096 - bytes.len()).min(512) as u64;
        if builtins::socket::recv(fd, &mut bytes, count, true).await? == 0 {
            return Ok(());
        }
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n")
        {
            if end + 4 != bytes.len() {
                return reply(
                    fd,
                    400,
                    "application/json",
                    br#"{"ok":false,"error":"Request body exceeds budget"}"#,
                    None,
                )
                .await;
            }
            let request =
                core::str::from_utf8(&bytes).map_err(|_| input_error())?;
            return handle(fd, request).await;
        }
    }
}

/// Serves one connection and closes it.
async fn connection(fd: OwnedFd) -> Result<()> {
    let result = receive(fd.as_raw_fd()).await;
    let closed = fd.close().await;
    closed?;
    result
}

/// Serves the board page on the address `assets/listen` names, eight
/// connections at a time.
#[export]
pub async fn serve() -> Result<()> {
    let address: SocketAddr =
        read_text("assets/listen", 128).await?.trim().parse()?;
    let listener = builtins::socket::bind_tcp(address).await?;
    builtins::socket::listen(listener.as_raw_fd(), 8).await?;
    let mut accepted =
        builtins::socket_stream::accept_multishot(listener.as_raw_fd()).await?;
    let mut pending = FuturesUnordered::new();
    loop {
        if pending.is_empty() {
            match accepted.try_next().await? {
                Some(fd) => pending.push(connection(fd)),
                None => break,
            }
        } else if pending.len() == 8 {
            let _ = pending.next().await;
        } else {
            match select(accepted.try_next(), pending.next()).await {
                Either::Left((fd, _)) => match fd? {
                    Some(fd) => pending.push(connection(fd)),
                    None => break,
                },
                Either::Right((_, _)) => (),
            }
        }
    }
    while pending.next().await.is_some() {}
    listener.close().await
}
