//! Display discovery through the wasm-direct fs host calls: the process
//! environment (`/proc/self/environ`), the display name, its TCP address
//! and the MIT-MAGIC-COOKIE-1 from the Xauthority file.

use alloc::{format, string::String, vec::Vec};
use core::net::Ipv4Addr;

use wasm_direct_core::{
    builtins,
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
};

pub const COOKIE_NAME: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// A run of ASCII digits as a number, digit by digit (the polyasm32 build of
/// `str::parse` misreads numbers, so every number here goes through this).
pub fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 18 {
        return None;
    }
    let mut value: u64 = 0;
    for &byte in text.as_bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u64::from(byte - b'0');
    }
    Some(value)
}

/// A dotted-quad IPv4 address.
pub fn ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut parts = text.split('.');
    for octet in &mut octets {
        *octet = u8::try_from(digits(parts.next()?)?).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

/// Family codes of Xauthority entries.
const FAMILY_INTERNET: u16 = 0;
const FAMILY_LOCAL: u16 = 256;

/// Reads a whole file through `pread` until end of file: `/proc` files
/// report size 0, so the size in the file metadata stays unused.
pub async fn read_all(path: &str) -> Option<Vec<u8>> {
    let path = PathBuf::try_from(path).ok()?;
    let file = File::open(&path, FileOptions::default().read_only()).await.ok()?.forget();
    let fd = file.as_raw_fd();
    let mut data: Vec<u8> = Vec::new();
    loop {
        let offset = data.len() as i64;
        match builtins::pipe::pread(fd, offset, &mut data, 16_384, false).await {
            Ok(count) if count > 0 => {}
            _ => break,
        }
    }
    let _ = file.close().await;
    Some(data)
}

/// The variables the X11 client takes from the process environment.
#[derive(Default)]
pub struct Environment {
    pub display: Option<String>,
    pub xauthority: Option<String>,
    pub home: Option<String>,
}

impl Environment {
    /// Reads `/proc/self/environ` of the wasm-direct process.
    pub async fn read() -> Self {
        let mut env = Self::default();
        let Some(data) = read_all("/proc/self/environ").await else {
            return env;
        };
        for entry in data.split(|&byte| byte == 0) {
            let text = String::from_utf8_lossy(entry);
            let Some((name, value)) = text.split_once('=') else {
                continue;
            };
            let value = String::from(value);
            match name {
                "DISPLAY" => env.display = Some(value),
                "XAUTHORITY" => env.xauthority = Some(value),
                "HOME" => env.home = Some(value),
                _ => {}
            }
        }
        env
    }
}

/// A parsed display name `[protocol/]host:number[.screen]`.
pub struct Display {
    pub text: String,
    pub host: String,
    pub number: u32,
    pub screen: u32,
}

impl Display {
    pub fn parse(text: &str) -> Option<Self> {
        let (host, rest) = text.trim().rsplit_once(':')?;
        let host = host.strip_prefix("tcp/").or_else(|| host.strip_prefix("inet/")).unwrap_or(host);
        let (number, screen) = rest.split_once('.').unwrap_or((rest, "0"));
        Some(Self {
            text: String::from(text.trim()),
            host: String::from(host),
            number: u32::try_from(digits(number)?).ok()?,
            screen: digits(screen).and_then(|screen| u32::try_from(screen).ok()).unwrap_or(0),
        })
    }

    /// `:N`, `unix:N` and socket paths name a unix-domain socket X server.
    pub fn unix(&self) -> bool {
        self.host.is_empty() || self.host == "unix" || self.host.starts_with('/') || self.host.starts_with("unix/")
    }

    /// TCP port of the display: 6000 + N.
    pub fn port(&self) -> u16 {
        (6000 + self.number) as u16
    }

    /// The IPv4 address to connect to: loopback for local and `localhost`
    /// names, a dotted quad as written, other names from `/etc/hosts`.
    pub async fn address(&self) -> Option<Ipv4Addr> {
        if self.unix() || self.host.eq_ignore_ascii_case("localhost") {
            return Some(Ipv4Addr::LOCALHOST);
        }
        if let Some(address) = ipv4(&self.host) {
            return Some(address);
        }
        let hosts = read_all("/etc/hosts").await?;
        let text = String::from_utf8_lossy(&hosts);
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut fields = line.split_whitespace();
            let Some(address) = fields.next() else { continue };
            if fields.any(|name| name.eq_ignore_ascii_case(&self.host)) {
                if let Some(address) = ipv4(address) {
                    return Some(address);
                }
            }
        }
        None
    }
}

/// The Xauthority file: `-xauth PATH`, then `XAUTHORITY`, then `$HOME/.Xauthority`.
pub fn xauthority_path(option: Option<&str>, env: &Environment) -> Option<String> {
    if let Some(path) = option {
        return Some(String::from(path));
    }
    if let Some(path) = env.xauthority.as_deref().filter(|path| !path.is_empty()) {
        return Some(String::from(path));
    }
    env.home.as_deref().map(|home| format!("{}/.Xauthority", home.trim_end_matches('/')))
}

fn field<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::from(u16::from_be_bytes([*data.get(*pos)?, *data.get(*pos + 1)?]));
    let start = *pos + 2;
    let value = data.get(start..start + len)?;
    *pos = start + len;
    Some(value)
}

/// The MIT-MAGIC-COOKIE-1 for display `number`. Entries read as
/// family (u16 BE), address, number, name, data (each u16 BE length +
/// bytes). sshd writes its forwarded display as `<host>/unix:N` (family
/// Local). The order of preference: Local with this host name, Internet
/// 127.0.0.1, then any other entry for the number (Wild included).
pub fn cookie(data: &[u8], number: u32, hostname: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let mut loopback = None;
    let mut other = None;
    while pos + 2 <= data.len() {
        let family = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let address = field(data, &mut pos)?;
        let entry_number = field(data, &mut pos)?;
        let name = field(data, &mut pos)?;
        let secret = field(data, &mut pos)?;
        let same_number = core::str::from_utf8(entry_number).ok().and_then(digits) == Some(u64::from(number));
        if name != COOKIE_NAME || !(entry_number.is_empty() || same_number) {
            continue;
        }
        match family {
            FAMILY_LOCAL if address == hostname => return Some(secret.to_vec()),
            FAMILY_INTERNET if address == [127, 0, 0, 1] => {
                loopback.get_or_insert_with(|| secret.to_vec());
            }
            _ => {
                other.get_or_insert_with(|| secret.to_vec());
            }
        }
    }
    loopback.or(other)
}

/// This machine's host name, as sshd writes it into Xauthority entries.
pub async fn hostname() -> Vec<u8> {
    let mut name = read_all("/proc/sys/kernel/hostname").await.unwrap_or_default();
    while name.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        name.pop();
    }
    name
}

/// User plus system CPU time of this process in clock ticks (1/100 s).
pub async fn cpu_ticks() -> Option<u64> {
    let data = read_all("/proc/self/stat").await?;
    let text = String::from_utf8_lossy(&data);
    let (_, rest) = text.rsplit_once(')')?;
    let mut fields = rest.split_whitespace().skip(11);
    let user = digits(fields.next()?)?;
    let system = digits(fields.next()?)?;
    Some(user + system)
}
