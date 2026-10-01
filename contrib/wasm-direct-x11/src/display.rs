//! Display discovery: the display name and the Xauthority path the guest
//! hands in, the TCP address of the display (a dotted quad, loopback, or a
//! name from `/etc/hosts` through the fs host calls) and the
//! MIT-MAGIC-COOKIE-1 from the Xauthority file.

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::net::{Ipv4Addr, SocketAddrV4};

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    primitive::{SplitPrimitive, U64Primitive},
    result::Result,
};

/// The authorization protocol name this client speaks.
pub const COOKIE_NAME: &[u8] = b"MIT-MAGIC-COOKIE-1";

/// Family codes of Xauthority entries.
const FAMILY_INTERNET: u16 = 0;
const FAMILY_LOCAL: u16 = 256;

/// Reads a whole file through `pread` until end of file and closes it
/// explicitly.
///
/// `/proc` files report size 0, so the loop reads to the end.
pub async fn read_all(path: &str) -> Option<Vec<u8>> {
    // Open
    let path = PathBuf::try_from(path).ok()?;
    let file = File::open(&path, FileOptions::default().read_only())
        .await
        .ok()?
        .forget();
    let fd = file.as_raw_fd();

    // Read
    let mut data: Vec<u8> = Vec::new();
    loop {
        let offset = data.len().to_i64();
        match builtins::pipe::pread(fd, offset, &mut data, 16_384, false).await
        {
            Ok(count) if count > 0 => {}
            _ => break,
        }
    }

    // Close
    let _ = file.close().await; // ignore errors
    Some(data)
}

/// A parsed display name `[protocol/]host:number[.screen]`.
#[derive(Clone, Debug)]
pub struct DisplayName {
    pub text: String,
    pub host: String,
    pub number: u32,
    pub screen: u32,
}

impl DisplayName {
    /// Parses a display name `[protocol/]host:number[.screen]`.
    #[inline]
    pub fn parse(text: &str) -> Option<Self> {
        let (host, rest) = text.trim().rsplit_once(':')?;
        let host = host
            .strip_prefix("tcp/")
            .or_else(|| host.strip_prefix("inet/"))
            .unwrap_or(host);
        let (number, screen) = rest.split_once('.').unwrap_or((rest, "0"));
        Some(Self {
            text: String::from(text.trim()),
            host: String::from(host),
            number: number.parse().ok()?,
            screen: screen.parse().unwrap_or(0),
        })
    }

    /// Answers whether the name points at a unix-domain socket X server:
    /// `:N`, `unix:N` and socket paths.
    #[inline]
    pub fn unix(&self) -> bool {
        !self.text.starts_with("tcp/")
            && !self.text.starts_with("inet/")
            && (self.host.is_empty()
                || self.host == "unix"
                || self.host.starts_with('/')
                || self.host.starts_with("unix/"))
    }

    /// Answers the unix-domain socket path of this display.
    #[inline]
    pub fn unix_path(&self) -> Option<String> {
        if !self.unix() {
            return None;
        }
        match self.host.strip_prefix("unix/").unwrap_or(&self.host) {
            "" | "unix" => Some(format!("/tmp/.X11-unix/X{}", self.number)),
            path => Some(String::from(path)),
        }
    }

    /// Answers the TCP port of the display: 6000 + N.
    #[inline]
    pub fn port(&self) -> u16 {
        (6000 + self.number).low_half()
    }

    /// Answers the IPv4 address to connect to: loopback for local and
    /// `localhost` names, a dotted quad as written, other names from
    /// `/etc/hosts`.
    pub async fn address(&self) -> Option<Ipv4Addr> {
        if self.unix()
            || self.host.is_empty()
            || self.host.eq_ignore_ascii_case("localhost")
        {
            return Some(Ipv4Addr::LOCALHOST);
        }
        if let Ok(address) = self.host.parse() {
            return Some(address);
        }
        let hosts = read_all("/etc/hosts").await?;
        let text = String::from_utf8_lossy(&hosts);
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut fields = line.split_whitespace();
            let Some(address) = fields.next() else {
                continue;
            };
            if fields.any(|name| name.eq_ignore_ascii_case(&self.host))
                && let Ok(address) = address.parse()
            {
                return Some(address);
            }
        }
        None
    }
}

/// Reads one `u16` BE length-prefixed field of an Xauthority entry.
fn field<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::from(u16::from_be_bytes([
        *data.get(*pos)?,
        *data.get(*pos + 1)?,
    ]));
    let start = *pos + 2;
    let value = data.get(start..start + len)?;
    *pos = start + len;
    Some(value)
}

/// Answers the MIT-MAGIC-COOKIE-1 for display `number` at `server`.
///
/// Entries read as family (u16 BE), address, number, name, data (each u16 BE
/// length + bytes). sshd writes its forwarded display as `<host>/unix:N`
/// (family Local). For a loopback server the order of preference is Local
/// with this host name, Internet 127.0.0.1, then any other entry for the
/// number (Wild included). For another server it is the Internet entry with
/// its address, then the other remote entries, as Xlib picks them; this
/// host's Local and loopback entries belong to its own displays and stay
/// out.
pub fn cookie(
    data: &[u8],
    number: u32,
    hostname: &[u8],
    server: Ipv4Addr,
) -> Option<Vec<u8>> {
    let local = server.is_loopback();
    let server = server.octets();
    let mut pos = 0;
    let mut loopback = None;
    let mut other = None;
    while pos + 2 <= data.len() {
        // Parse an entry
        let family = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let address = field(data, &mut pos)?;
        let entry_number = field(data, &mut pos)?;
        let name = field(data, &mut pos)?;
        let secret = field(data, &mut pos)?;
        let same_number = core::str::from_utf8(entry_number)
            .ok()
            .and_then(|text| text.parse::<u32>().ok())
            == Some(number);
        if name != COOKIE_NAME || !(entry_number.is_empty() || same_number) {
            continue;
        }

        // Rank a remote server's entries
        if !local {
            match family {
                FAMILY_INTERNET if address == server => {
                    return Some(secret.to_vec());
                }
                FAMILY_LOCAL => {}
                FAMILY_INTERNET if address.first() == Some(&127) => {}
                _ => {
                    other.get_or_insert_with(|| secret.to_vec());
                }
            }
            continue;
        }

        // Rank a loopback server's entries
        match family {
            FAMILY_LOCAL if address == hostname => {
                return Some(secret.to_vec());
            }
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

/// Answers this machine's host name, as sshd writes it into Xauthority
/// entries.
pub async fn hostname() -> Vec<u8> {
    let mut name = read_all("/proc/sys/kernel/hostname")
        .await
        .unwrap_or_default();
    while name.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
        name.pop();
    }
    name
}

/// A display ready to connect to: its name, TCP address and authorization.
#[derive(Clone, Debug)]
pub struct Display {
    pub name: DisplayName,
    pub address: SocketAddrV4,
    /// The Xauthority file the cookie comes from.
    pub xauthority: Option<String>,
    /// The MIT-MAGIC-COOKIE-1 secret for this display.
    pub cookie: Option<Vec<u8>>,
}

impl Display {
    /// Finds the display named by `display` (a `-display HOST:N` style
    /// value) and its cookie in the Xauthority file `xauth` (a `-xauth PATH`
    /// style value). Answers `Ok(None)` when `display` is empty.
    pub async fn discover(
        display: Option<&str>,
        xauth: Option<&str>,
    ) -> Result<Option<Self>> {
        // Name the display
        let Some(text) = display.filter(|text| !text.trim().is_empty()) else {
            return Ok(None);
        };
        let Some(name) = DisplayName::parse(text) else {
            bail!(
                InvalidInput,
                "DISPLAY \"{text}\" reads as neither HOST:N nor :N"
            )
        };

        // Resolve the host
        let Some(ip) = name.address().await else {
            bail!(
                NotFound,
                "host \"{}\" of DISPLAY {text} stays unresolved (loopback, \
                 dotted quad, /etc/hosts); pass -display A.B.C.D:N",
                name.host,
            )
        };

        // Pick the cookie
        let xauthority = xauth
            .filter(|path| !path.trim().is_empty())
            .map(String::from);
        let cookie = match &xauthority {
            Some(path) => {
                let host = hostname().await;
                read_all(path)
                    .await
                    .and_then(|data| cookie(&data, name.number, &host, ip))
            }
            None => None,
        };

        // Complete
        Ok(Some(Self {
            address: SocketAddrV4::new(ip, name.port()),
            name,
            xauthority,
            cookie,
        }))
    }

    /// Answers one console line: the display, its socket path or address and
    /// the authorization.
    #[inline]
    pub fn describe(&self) -> String {
        let target = self
            .name
            .unix_path()
            .unwrap_or_else(|| format!("{}", self.address));
        format!(
            "DISPLAY {} -> {}, {}",
            self.name.text,
            target,
            self.auth_text(),
        )
    }

    /// Answers the authorization part of [`Display::describe`].
    #[inline]
    pub fn auth_text(&self) -> String {
        let path = self.xauthority.as_deref().unwrap_or("-");
        match &self.cookie {
            Some(cookie) => format!(
                "MIT-MAGIC-COOKIE-1 ({} bytes) from {path}",
                cookie.len(),
            ),
            None => {
                format!(
                    "display {} cookie absent from {path}",
                    self.name.number
                )
            }
        }
    }
}
