//! Filesystem paths resolved from the Linux process mount table.

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins::pipe,
    error::bail,
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};

/// A snapshot of the calling process's mount table.
pub struct Mounts(Vec<u8>);

impl Mounts {
    /// Reads the mount table through the procfs bootstrap entry.
    pub async fn read() -> Result<Self> {
        let path = PathBuf::try_new("/proc/self/mountinfo")?;
        let file =
            File::open(&path, FileOptions::default().read_only()).await?;
        let read: Result<Vec<u8>> = async {
            let mut bytes = Vec::new();
            loop {
                let Ok(offset) = i64::try_from(bytes.len()) else {
                    bail!(InvalidData, "the process mount table is too large");
                };
                if pipe::pread(
                    file.as_raw_fd(),
                    offset,
                    &mut bytes,
                    4096,
                    false,
                )
                .await?
                    == 0
                {
                    return Ok(bytes);
                }
            }
        }
        .await;
        let closed = file.close().await;
        let bytes = read?;
        closed?;
        Ok(Self(bytes))
    }

    /// Returns the complete procfs mount that exposes this process.
    pub fn procfs(&self) -> Result<PathBuf> {
        let mut mounts = self.roots("proc");
        let preferred = "/proc";
        let first = mounts.next();
        let path = if first == Some(preferred)
            || mounts.any(|path| path == preferred)
        {
            Some(preferred)
        } else {
            first
        };
        Self::path(path, "procfs")
    }

    /// Returns a complete sysfs mount in the current namespace.
    pub fn sysfs(&self) -> Result<PathBuf> {
        Self::path(self.roots("sysfs").next(), "sysfs")
    }

    fn roots<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a str> {
        self.0.split(|byte| *byte == b'\n').filter_map(move |line| {
            let (mount, filesystem) =
                core::str::from_utf8(line).ok()?.split_once(" - ")?;
            let mut fields = mount.split_ascii_whitespace().skip(3);
            if filesystem.split_ascii_whitespace().next()? != kind
                || fields.next()? != "/"
            {
                return None;
            }
            fields.next().filter(|path| path.starts_with('/'))
        })
    }

    fn path(directory: Option<&str>, kind: &str) -> Result<PathBuf> {
        let Some(directory) = directory else {
            bail!(
                NotFound,
                "no complete {kind} mount in the process mount table"
            );
        };
        PathBuf::try_from(
            directory
                .replace("\\040", " ")
                .replace("\\011", "\t")
                .replace("\\012", "\n")
                .replace("\\134", "\\"),
        )
    }
}
