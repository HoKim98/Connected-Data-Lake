//! Reading the kernel's attribute trees through the core file operations.
//!
//! A sysfs attribute reports a size of 4096 and a procfs file a size of
//! zero, so every read here is a `pread` loop from offset zero. The kernel
//! answers a sysfs attribute whole in its first read (a text attribute up to
//! its page, a binary one up to its size), as a regular file answers up to
//! its end, so an attribute read ends on the first read shorter than the
//! bytes asked: one open, one `pread` and one close. A procfs sequence file
//! answers in pieces, so its reads ([`read_bytes`], [`proc_text`]) end on
//! the first read answering zero bytes. Every `pread` returns after its
//! first transfer. Directories come from `listdir`; the walk names every
//! entry by the directory it sits in and reads links only through the files
//! behind them.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use wasm_direct_core::{
    builtins,
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    futures::StreamExt,
    path::PathBuf,
    primitive::{Primitive, U64Primitive},
    result::Result,
};

use crate::consts::sysfs::CHUNK;

/// The kind of one directory entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    File,
    Link,
    Other,
}

/// One directory entry, `.` and `..` left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
}

/// Reads one descriptor from `offset` zero: each `pread` starts where the
/// bytes read so far end and returns after its first transfer; the read ends
/// on a zero-byte answer, and with `short` on an answer below [`CHUNK`].
async fn read_until(fd: RawFd, short: bool) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        let offset = buf.len().to_u64().to_i64();
        let read =
            builtins::pipe::pread(fd, offset, &mut buf, CHUNK, true).await?;
        if read == 0 || (short && read < CHUNK) {
            return Ok(buf);
        }
    }
}

async fn read_path(path: &str, short: bool) -> Result<Vec<u8>> {
    let path = PathBuf::try_from(path)?;
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&path, options).await?.into_raw_fd();
    let read = read_until(fd, short).await;
    let closed = builtins::pipe::close(fd).await;
    let buf = read?;
    closed?;
    Ok(buf)
}

/// Reads a whole file to its first zero-byte read, whatever size its
/// metadata reports: procfs sequence files and pipes.
pub async fn read_bytes(path: &str) -> Result<Vec<u8>> {
    read_path(path, false).await
}

/// Reads a sysfs attribute or a regular file: the read ends on the first
/// answer shorter than the bytes asked.
pub async fn read_attr(path: &str) -> Result<Vec<u8>> {
    read_path(path, true).await
}

fn trimmed(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    text.trim_end_matches(['\n', '\0']).to_string()
}

/// Reads a whole procfs file with its trailing newline removed.
pub async fn read_text(path: &str) -> Result<String> {
    Ok(trimmed(&read_bytes(path).await?))
}

/// Reads a whole procfs file, answering `None` when the kernel holds it back.
pub async fn proc_text(path: &str) -> Option<String> {
    read_text(path).await.ok()
}

/// Finds a complete procfs tree in the process's mount table.
pub(crate) async fn proc_root() -> String {
    const BOOTSTRAP: &str = "/proc";
    mount_root(BOOTSTRAP, "proc", BOOTSTRAP).await
}

/// Finds sysfs using the current mount namespace.
pub(crate) async fn sys_root(procfs: &str) -> String {
    mount_root(procfs, "sysfs", "/sys").await
}

/// Finds devtmpfs or the device tmpfs published in a container.
pub(crate) async fn dev_root(procfs: &str) -> Option<String> {
    let table = proc_text(&join(procfs, "self/mountinfo"))
        .await
        .unwrap_or_default();
    let mounts: Vec<_> = table.lines().filter_map(Mount::parse).collect();
    for pts in mounts
        .iter()
        .filter(|mount| mount.kind == "devpts" && mount.root == "/")
    {
        if let Some(device) = mounts.iter().find(|mount| {
            mount.id == pts.parent
                && mount.root == "/"
                && matches!(mount.kind, "devtmpfs" | "tmpfs")
        }) {
            let path = mount_path(device.directory);
            if has_null_device(&path).await {
                return Some(path);
            }
        }
    }
    for kind in ["devtmpfs", "tmpfs"] {
        for mount in mounts
            .iter()
            .filter(|mount| mount.root == "/" && mount.kind == kind)
        {
            let path = mount_path(mount.directory);
            if has_null_device(&path).await {
                return Some(path);
            }
        }
    }
    None
}

async fn has_null_device(directory: &str) -> bool {
    let Ok(path) = PathBuf::try_from(join(directory, "null")) else {
        return false;
    };
    builtins::fs::statx(&path)
        .await
        .is_ok_and(|meta| meta.mode & 0o170000 == 0o020000)
}

pub(crate) async fn environment() -> Result<Vec<u8>> {
    read_bytes(&join(&proc_root().await, "self/environ")).await
}

/// Reads the installed machine ID or the host ID supplied to the service.
pub(crate) async fn machine_id(procfs: &str) -> Option<String> {
    const INSTALLED: [&str; 2] =
        ["/etc/machine-id", "/var/lib/dbus/machine-id"];
    for path in INSTALLED {
        if let Some(id) = text(path).await.filter(|id| valid_machine_id(id)) {
            return Some(id);
        }
    }

    let mut observed = None;
    if let Ok(environment) = read_bytes(&join(procfs, "self/environ")).await
        && let Some(directory) =
            environment.split(|&byte| byte == 0).find_map(|entry| {
                let value = entry.strip_prefix(b"CREDENTIALS_DIRECTORY=")?;
                core::str::from_utf8(value)
                    .ok()
                    .filter(|path| path.starts_with('/'))
            })
        && let Some(id) = text(&join(directory, "machine-id"))
            .await
            .filter(|id| valid_machine_id(id))
    {
        observed = Some(id);
    }

    let table = proc_text(&join(procfs, "self/mountinfo"))
        .await
        .unwrap_or_default();
    for mount in table.lines().filter_map(Mount::parse).filter(|mount| {
        INSTALLED.contains(&mount.root)
            && mount.options.split(',').any(|option| option == "ro")
    }) {
        let path = mount_path(mount.directory);
        if let Some(id) = text(&path).await.filter(|id| valid_machine_id(id)) {
            if observed.as_ref().is_some_and(|previous| previous != &id) {
                return None;
            }
            observed = Some(id);
        }
    }
    observed
}

fn valid_machine_id(id: &str) -> bool {
    id.len() == 32
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && u128::from_str_radix(id, 16)
            .is_ok_and(|id| !matches!(id, u128::MIN | u128::MAX))
}

async fn mount_root(procfs: &str, kind: &str, preferred: &str) -> String {
    let table = proc_text(&join(procfs, "self/mountinfo"))
        .await
        .unwrap_or_default();
    mounted_root(table.lines().filter_map(Mount::parse), kind, preferred)
}

struct Mount<'a> {
    id: &'a str,
    parent: &'a str,
    root: &'a str,
    directory: &'a str,
    options: &'a str,
    kind: &'a str,
}

impl<'a> Mount<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (mount, filesystem) = line.split_once(" - ")?;
        let mut fields = mount.split_ascii_whitespace();
        let id = fields.next()?;
        let parent = fields.next()?;
        fields.next()?; // Device major:minor.
        let root = fields.next()?;
        let directory = fields.next().filter(|path| path.starts_with('/'))?;
        let options = fields.next()?;
        let kind = filesystem.split_ascii_whitespace().next()?;
        Some(Self {
            id,
            parent,
            root,
            directory,
            options,
            kind,
        })
    }
}

fn mounted_root<'a>(
    mounts: impl Iterator<Item = Mount<'a>>,
    kind: &str,
    preferred: &str,
) -> String {
    let mut roots = mounts
        .filter(|mount| mount.root == "/" && mount.kind == kind)
        .map(|mount| mount.directory);
    if let Some(first) = roots.next() {
        if first == preferred || roots.any(|root| root == preferred) {
            return String::from(preferred);
        }
        return mount_path(first);
    }
    String::from(preferred)
}

fn mount_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Reads a text attribute with its trailing newline removed, answering
/// `None` when the kernel holds it back.
pub async fn text(path: &str) -> Option<String> {
    read_attr(path).await.ok().map(|bytes| trimmed(&bytes))
}

/// Parses a decimal attribute text.
pub fn parse<T: core::str::FromStr>(text: Option<String>) -> Option<T> {
    text.and_then(|text| text.trim().parse().ok())
}

/// Reads a hexadecimal attribute such as `0x1ed2`.
pub async fn hex(path: &str) -> Option<u32> {
    let text = text(path).await?;
    let digits = text.trim().trim_start_matches("0x");
    u32::from_str_radix(digits, 16).ok()
}

/// Reads a decimal attribute.
pub async fn number<T: core::str::FromStr>(path: &str) -> Option<T> {
    text(path).await?.trim().parse().ok()
}

/// Lists one directory.
pub async fn list(path: &str) -> Result<Vec<Entry>> {
    let path = PathBuf::try_from(path)?;
    let mut stream = builtins::fs_stream::listdir(&path).await?;
    let mut entries = Vec::new();
    while let Some(entry) = stream.next().await {
        let entry = entry?;
        let Ok(name) = entry.name() else { continue };
        let Ok(name) = name.to_str() else { continue };
        if name == "." || name == ".." {
            continue;
        }
        let kind = if entry.is_dir() {
            EntryKind::Directory
        } else if entry.is_symlink() {
            EntryKind::Link
        } else if entry.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        entries.push(Entry {
            name: name.to_string(),
            kind,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Lists one directory, answering an empty list when it is absent.
pub async fn names(path: &str) -> Vec<String> {
    list(path)
        .await
        .map(|entries| entries.into_iter().map(|entry| entry.name).collect())
        .unwrap_or_default()
}

/// Answers whether a path exists.
pub async fn exists(path: &str) -> bool {
    match PathBuf::try_from(path) {
        Ok(path) => builtins::fs::statx(&path).await.is_ok(),
        Err(_) => false,
    }
}

/// Splits `KEY=VALUE` lines, as `uevent` files carry them.
pub fn pairs(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

/// Expands a CPU or node list such as `0-3,8,10-11`.
pub fn ranges(text: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        match part.split_once('-') {
            Some((low, high)) => {
                if let (Ok(low), Ok(high)) =
                    (low.parse::<u32>(), high.parse::<u32>())
                {
                    out.extend(low..=high);
                }
            }
            None => {
                if let Ok(value) = part.parse() {
                    out.push(value);
                }
            }
        }
    }
    out
}

/// Joins a directory and an entry name.
pub fn join(dir: &str, name: &str) -> String {
    let mut path = String::with_capacity(dir.len() + name.len() + 1);
    path.push_str(dir.trim_end_matches('/'));
    path.push('/');
    path.push_str(name);
    path
}

/// Returns the size of a buffer as the `u64` the core operations take.
pub fn len_u64(len: usize) -> u64 {
    len.to_u64()
}

/// Returns a `u64` count as a `usize`, saturating.
pub fn to_usize(value: u64) -> usize {
    value.to_usize_or_max()
}
