//! A board status page served by a PolyASM guest: board facts, a Linux
//! overview and an LED blink, over HTTP.
//!
//! The address to listen on arrives on standard input. The page and the
//! build facts come from the wasm-direct-fs store, which takes in the two
//! served files from `assets/` at start. The service may set
//! `PICO_ASSET_ROOT` and `PICO_STORE_ROOT` to absolute directories. The
//! store uses the service's `STATE_DIRECTORY` when no explicit root is set.
//! Both roots otherwise use the working directory reported by the OS.
//! The service may select an LED from the kernel's LED class with
//! `PICO_LED_NAME`. An unambiguous LED is selected automatically otherwise.
//! Kernel and LED attributes are accessed in place.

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
    fs::{self, File, FileOptions},
    future::yield_now,
    futures::{
        StreamExt, TryStreamExt,
        future::{Either, join, join_all, select, try_join_all},
        stream::FuturesUnordered,
    },
    path::PathBuf,
    print::STDIN,
    result::Result,
};
use wasm_direct_fs::{filesystem::Filesystem, writer::Writer};

use self::consts::{
    ADDRESS_CHUNK, BLINK_CYCLES, BLINK_PHASE, BUILD, CONNECTIONS, CPUINFO,
    HEADER_CHUNK, HEADER_LIMIT, INDEX, MEMINFO, MOUNTINFO, NETWORK, OSRELEASE,
    PROC_FIELDS, ROUTES, UPTIME,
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
    led_name: Option<String>,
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
    String::from_utf8(read_bytes(path, limit).await?).map_err(|_| input_error())
}

/// Reads a file whose size may be reported as zero by procfs.
async fn read_bytes(path: &str, limit: u64) -> Result<Vec<u8>> {
    let path = PathBuf::try_from(path)?;
    let file = File::open(&path, FileOptions::default().read_only()).await?;
    let mut bytes = Vec::new();
    let read: Result<()> = async {
        while wide(bytes.len()) < limit {
            let count = limit - wide(bytes.len());
            let offset =
                i64::try_from(bytes.len()).map_err(|_| input_error())?;
            if builtins::pipe::pread(
                file.as_raw_fd(),
                offset,
                &mut bytes,
                count,
                false,
            )
            .await?
                == 0
            {
                break;
            }
        }
        Ok(())
    }
    .await;
    let closed = file.close().await;
    read?;
    closed?;
    Ok(bytes)
}

/// Writes one complete value to an existing sysfs attribute.
async fn write_host(path: &str, value: &[u8]) -> Result<()> {
    let path = PathBuf::try_from(path)?;
    let file = File::open(&path, FileOptions::default().write_only()).await?;
    let count = wide(value.len());
    let written =
        builtins::pipe::pwrite(value, file.as_raw_fd(), 0, count, false).await;
    let closed = file.close().await;
    if written? != count {
        return Err(ErrorKind::WriteZero.into());
    }
    closed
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

/// Selects an active IPv4 route, preferring the lowest-metric default
/// route and falling back to a connected interface on isolated networks.
fn route_interface(routes: &str) -> Option<&str> {
    const UP: u32 = 0x1;
    const GATEWAY: u32 = 0x2;
    const REJECT: u32 = 0x200;

    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let interface = fields.next()?;
            let destination = u32::from_str_radix(fields.next()?, 16).ok()?;
            let flags = u32::from_str_radix(fields.nth(1)?, 16).ok()?;
            let metric = fields.nth(2)?.parse::<u32>().ok()?;
            let mask = u32::from_str_radix(fields.next()?, 16).ok()?;
            if flags & (UP | REJECT) != UP {
                return None;
            }
            let default = destination == 0 && mask == 0;
            (default || flags & GATEWAY == 0)
                .then_some((!default, metric, interface))
        })
        .min()
        .map(|(_, _, interface)| interface)
}

/// Returns the mount point of a complete filesystem tree visible to this
/// process.
fn filesystem_mount(mountinfo: &str, kind: &str) -> Option<String> {
    mountinfo.lines().find_map(|line| {
        let (mount, filesystem) = line.split_once(" - ")?;
        if filesystem.split_ascii_whitespace().next()? != kind {
            return None;
        }
        let mut fields = mount.split_ascii_whitespace().skip(3);
        if fields.next()? != "/" {
            return None;
        }
        let directory = fields.next()?;
        directory.starts_with('/').then(|| mount_path(directory))
    })
}

fn mount_path(path: &str) -> String {
    // Decode the escaped backslash last so literal escape text survives.
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn filesystem_root(mountinfo: &str, kind: &str) -> Result<String> {
    filesystem_mount(mountinfo, kind)
        .ok_or_else(|| Error::from_kind(ErrorKind::NotFound))
}

async fn read_proc(root: &str, (file, limit): (&str, u64)) -> Result<String> {
    let path = format!("{}/{file}", root.trim_end_matches('/'));
    read_text((&path, limit)).await
}

fn environment_value<'a>(
    environment: &'a [u8],
    key: &[u8],
) -> Result<Option<&'a str>> {
    environment
        .split(|&byte| byte == 0)
        .find_map(|entry| entry.strip_prefix(key))
        .filter(|value| !value.is_empty())
        .map(|value| core::str::from_utf8(value).map_err(|_| input_error()))
        .transpose()
}

async fn process_environment(procfs: Option<&str>) -> Result<Vec<u8>> {
    let Some(procfs) = procfs else {
        return Ok(Vec::new());
    };
    let path = format!("{}/self/environ", procfs.trim_end_matches('/'));
    match read_bytes(&path, 1 << 20).await {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            Ok(Vec::new())
        }
        result => result,
    }
}

fn configured_path<'a>(
    environment: &'a [u8],
    key: &[u8],
) -> Result<Option<&'a str>> {
    match environment_value(environment, key)? {
        Some(path) if !path.starts_with('/') => {
            Err(ErrorKind::InvalidInput.into())
        }
        value => Ok(value),
    }
}

fn store_root(environment: &[u8]) -> Result<Option<&str>> {
    if let Some(path) = configured_path(environment, b"PICO_STORE_ROOT=")? {
        return Ok(Some(path));
    }
    let Some(directories) =
        environment_value(environment, b"STATE_DIRECTORY=")?
    else {
        return Ok(None);
    };
    let path = directories
        .split_once(':')
        .map_or(directories, |(first, _)| first);
    if !path.starts_with('/') {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(Some(path))
}

/// Uses the kernel's working-directory link in the visible procfs. The
/// relative directory keeps local launches working without a procfs mount.
fn working_directory(procfs: Option<&str>) -> String {
    match procfs {
        Some(root) => format!("{}/self/cwd", root.trim_end_matches('/')),
        None => String::from("."),
    }
}

async fn os_release(mounts: &str, procfs: Option<&str>) -> Result<String> {
    let environment = process_environment(procfs).await?;
    if let Some(path) = configured_path(&environment, b"PICO_OS_RELEASE_FILE=")?
    {
        return read_text((path, 8192)).await;
    }
    if let Some(directory) =
        environment_value(&environment, b"CREDENTIALS_DIRECTORY=")?
            .filter(|path| path.starts_with('/'))
    {
        let path = format!("{}/os-release", directory.trim_end_matches('/'));
        match read_text((&path, 8192)).await {
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            result => return result,
        }
    }
    // A read-only bind can carry the host's release file or an ancestor.
    let installed = ["/etc/os-release", "/usr/lib/os-release"];
    for source in installed {
        let prefixes = core::iter::once(source.len()).chain(
            source
                .rmatch_indices('/')
                .map(|(end, _)| end)
                .filter(|&end| end != 0),
        );
        for end in prefixes {
            let relative = &source[end..];
            for path in read_only_mounts(mounts, &source[..end]) {
                let path = if relative.is_empty() {
                    path
                } else {
                    format!("{}{relative}", path.trim_end_matches('/'))
                };
                match read_text((&path, 8192)).await {
                    Err(error) if *error.kind() == ErrorKind::NotFound => {}
                    result => return result,
                }
            }
        }
    }
    // os-release(5) puts the administrator's file ahead of the vendor's.
    for path in installed {
        match read_text((path, 8192)).await {
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            result => return result,
        }
    }
    Err(ErrorKind::NotFound.into())
}

fn read_only_mounts<'a>(
    mounts: &'a str,
    source: &'a str,
) -> impl Iterator<Item = String> + 'a {
    mounts.lines().filter_map(move |line| {
        let (mount, _) = line.split_once(" - ")?;
        let mut fields = mount.split_ascii_whitespace().skip(3);
        let root = fields.next()?;
        let path = fields.next().filter(|path| path.starts_with('/'))?;
        let options = fields.next()?;
        (root == source && options.split(',').any(|option| option == "ro"))
            .then(|| mount_path(path))
    })
}

/// Reads the route table each time so a change of interface is visible.
async fn network_directory(procfs: &str, sysfs: &str) -> Option<String> {
    let routes = read_proc(procfs, ROUTES).await.ok()?;
    let interface = route_interface(&routes)?;
    Some(format!(
        "{}/class/net/{interface}",
        sysfs.trim_end_matches('/')
    ))
}

/// Finds the selected LED, or the single usable LED when none is selected.
async fn led_directory(sysfs: &str, led_name: Option<&str>) -> Result<String> {
    let leds = format!("{}/class/leds", sysfs.trim_end_matches('/'));
    let root = PathBuf::try_from(leds.as_str())?;
    let mut entries = builtins::fs_stream::listdir(&root).await?;
    let mut selected = None;
    while let Some(entry) = entries.try_next().await? {
        if !entry.is_symlink() && !entry.is_dir() {
            continue;
        }
        let name = entry.name().map_err(|_| input_error())?;
        let Ok(name) = name.to_str() else { continue };
        if matches!(name, "." | "..") || led_name.is_some_and(|led| led != name)
        {
            continue;
        }
        let directory = format!("{leds}/{name}");
        let trigger = format!("{directory}/trigger");
        let brightness = format!("{directory}/brightness");
        let maximum = format!("{directory}/max_brightness");
        let Ok([trigger, brightness, maximum]) =
            read_texts([(&trigger, 4096), (&brightness, 128), (&maximum, 128)])
                .await
        else {
            continue;
        };
        let (Ok(brightness), Ok(maximum)) = (
            brightness.trim().parse::<u32>(),
            maximum.trim().parse::<u32>(),
        ) else {
            continue;
        };
        if maximum == 0 || brightness > maximum || active(&trigger).is_err() {
            continue;
        }
        if selected.is_some() {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        selected = Some(directory);
    }
    selected.ok_or_else(|| Error::from_kind(ErrorKind::NotFound))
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
async fn status(address: SocketAddr, led_name: Option<&str>) -> Result<String> {
    let mounts = read_text(MOUNTINFO).await?;
    let procfs = filesystem_root(&mounts, "proc")?;
    let sysfs = filesystem_root(&mounts, "sysfs")?;
    let network = async {
        let directory = network_directory(&procfs, &sysfs).await?;
        let speed =
            read_text((&format!("{directory}/speed"), 128)).await.ok()?;
        speed.trim().parse::<i32>().ok()
    };
    let (facts, (speed, led)) = join(
        try_join_all(
            [CPUINFO, MEMINFO, UPTIME, OSRELEASE]
                .map(|file| read_proc(&procfs, file)),
        ),
        join(network, led_directory(&sysfs, led_name)),
    )
    .await;
    let [cpu, memory, uptime, kernel]: [String; 4] =
        facts?.try_into().map_err(|_| input_error())?;
    let led = led?;
    let triggers = read_text((&format!("{led}/trigger"), 4096)).await?;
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
    let speed = speed.unwrap_or(-1);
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
    let mounts = read_text(MOUNTINFO).await.unwrap_or_default();
    let procfs = filesystem_mount(&mounts, "proc");
    let procfs = procfs.as_deref();
    let sysfs = filesystem_mount(&mounts, "sysfs");
    let network = async {
        let directory = match (procfs, sysfs.as_deref()) {
            (Some(procfs), Some(sysfs)) => {
                network_directory(procfs, sysfs).await
            }
            _ => None,
        };
        join_all(NETWORK.map(|(_, attribute)| {
            let directory = directory.as_deref();
            async move {
                let directory = directory?;
                read_text((&format!("{directory}/{attribute}"), 128))
                    .await
                    .ok()
            }
        }))
        .await
    };
    let (texts, (release, network)) = join(
        join_all(PROC_FIELDS.map(|(_, file)| async move {
            read_proc(procfs?, file).await.ok()
        })),
        join(os_release(&mounts, procfs), network),
    )
    .await;
    let mut body = String::from("{");
    let fields = PROC_FIELDS
        .into_iter()
        .zip(texts)
        .map(|((name, _), text)| (name, text))
        .chain([("os_release", release.ok())])
        .chain(
            NETWORK
                .into_iter()
                .zip(network)
                .map(|((name, _), text)| (name, text)),
        );
    for (index, (name, text)) in fields.enumerate() {
        if index > 0 {
            body.push(',');
        }
        body.push_str(&json_string(name));
        body.push(':');
        match text {
            Some(text) => body.push_str(&json_string(text.trim())),
            None => body.push_str("null"),
        }
    }
    body.push('}');
    body
}

/// Blinks the LED and restores its trigger and brightness.
async fn blink(led_name: Option<&str>) -> Result<String> {
    let mounts = read_text(MOUNTINFO).await?;
    let directory =
        led_directory(&filesystem_root(&mounts, "sysfs")?, led_name).await?;
    let trigger = format!("{directory}/trigger");
    let level = format!("{directory}/brightness");
    let maximum = format!("{directory}/max_brightness");
    let [triggers, brightness, maximum] =
        read_texts([(&trigger, 4096), (&level, 128), (&maximum, 128)]).await?;
    let original = active(&triggers)?;
    let blinked: Result<()> = async {
        write_host(&trigger, b"none").await?;
        for _cycle in 0..BLINK_CYCLES {
            for value in [maximum.trim().as_bytes(), b"0".as_slice()] {
                write_host(&level, value).await?;
                builtins::time::sleep(BLINK_PHASE).await?;
                yield_now().await;
            }
        }
        Ok(())
    }
    .await;
    let restored_brightness =
        write_host(&level, brightness.trim().as_bytes()).await;
    let restored_trigger = write_host(&trigger, original.as_bytes()).await;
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
            blink(assets.led_name.as_deref()).await
        }
        Endpoint::Status => status(address, assets.led_name.as_deref()).await,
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
    let mounts = read_text(MOUNTINFO).await.unwrap_or_default();
    let procfs = filesystem_mount(&mounts, "proc");
    let environment = process_environment(procfs.as_deref()).await?;
    let source = configured_path(&environment, b"PICO_ASSET_ROOT=")?;
    let root = store_root(&environment)?;
    let working = working_directory(procfs.as_deref());
    let source = source.unwrap_or(&working);
    let root = root.unwrap_or(&working);
    let store = Filesystem::new(root);
    let writer = Writer::new(root);
    let source = PathBuf::try_from(source)?;
    for name in [INDEX, BUILD] {
        let contents = fs::read(&source.join(name)).await?;
        writer.write(name, &contents).await?;
    }
    let assets = Assets {
        page: store.read(INDEX).await?,
        build: store.read(BUILD).await?,
        led_name: environment_value(&environment, b"PICO_LED_NAME=")?
            .map(String::from),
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
