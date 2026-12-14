//! Filesystem paths resolved from the Linux process mount table.

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins::{fs, pipe},
    error::{Error, ErrorKind, bail},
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
        Self::read_proc_file(&path).await.map(Self)
    }

    /// Reads a procfs file whose stat size need not describe its contents.
    pub(crate) async fn read_proc_file(path: &PathBuf) -> Result<Vec<u8>> {
        let file = File::open(path, FileOptions::default().read_only()).await?;
        let read: Result<Vec<u8>> = async {
            let mut bytes = Vec::new();
            loop {
                let Ok(offset) = i64::try_from(bytes.len()) else {
                    bail!(InvalidData, "the procfs file is too large");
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
        Ok(bytes)
    }

    /// Reads the service's startup environment from the process filesystem.
    pub async fn process_environment(&self) -> Result<Vec<u8>> {
        let path = self.procfs()?.join("self/environ");
        match Self::read_proc_file(&path).await {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::PermissionDenied
                ) =>
            {
                Ok(Vec::new())
            }
            environment => environment,
        }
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

    /// Returns the kernel's mount table as UTF-8 for callers that need mount
    /// sources and device numbers.
    pub fn text(&self) -> Result<&str> {
        core::str::from_utf8(&self.0)
            .map_err(|error| Error::InvalidData(format_args!("{error}")))
    }

    /// Reads a system file in the supplied precedence order, using the
    /// visible path of a read-only bind mount when the installed path is
    /// absent from this mount namespace.
    pub async fn read_system_file(sources: &[&str]) -> Result<Vec<u8>> {
        let mut mounts = None;
        for &source in sources {
            match wasm_direct_core::fs::read(&PathBuf::try_from(source)?).await
            {
                Ok(bytes) => return Ok(bytes),
                Err(error) if *error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            if mounts.is_none() {
                mounts = Some(Self::read().await);
            }
            if let Some(Ok(table)) = &mounts {
                for path in table.read_only_file_mounts(source) {
                    match wasm_direct_core::fs::read(&path?).await {
                        Ok(bytes) => return Ok(bytes),
                        Err(error) if *error.kind() == ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        Err(ErrorKind::NotFound.into())
    }

    /// Reads a host system file exposed by a read-only bind mount, then
    /// falls back to the normal installed locations.
    pub async fn read_host_system_file(sources: &[&str]) -> Result<Vec<u8>> {
        if let Ok(table) = Self::read().await {
            for &source in sources {
                for path in table.read_only_file_mounts(source) {
                    match wasm_direct_core::fs::read(&path?).await {
                        Err(error) if *error.kind() == ErrorKind::NotFound => {}
                        result => return result,
                    }
                }
            }
        }
        for &source in sources {
            match wasm_direct_core::fs::read(&PathBuf::try_from(source)?).await
            {
                Err(error) if *error.kind() == ErrorKind::NotFound => {}
                result => return result,
            }
        }
        Err(ErrorKind::NotFound.into())
    }

    /// Returns the visible paths of read-only mounts of a particular file.
    /// Prefer a mount of the file itself, then its closest mounted ancestor.
    pub(crate) fn read_only_file_mounts<'a>(
        &'a self,
        source: &'a str,
    ) -> impl Iterator<Item = Result<PathBuf>> + 'a {
        let directories = source
            .rmatch_indices('/')
            .filter(|(end, _)| *end != 0)
            .flat_map(move |(end, _)| {
                let parent = &source[..end];
                let relative = &source[end + 1..];
                self.read_only_mounts(parent)
                    .map(move |path| path.map(|path| path.join(relative)))
            });
        self.read_only_mounts(source).chain(directories)
    }

    fn read_only_mounts<'a>(
        &'a self,
        source: &'a str,
    ) -> impl Iterator<Item = Result<PathBuf>> + 'a {
        self.0.split(|byte| *byte == b'\n').filter_map(move |line| {
            let (mount, _) =
                core::str::from_utf8(line).ok()?.split_once(" - ")?;
            let mut fields = mount.split_ascii_whitespace().skip(3);
            let root = fields.next()?;
            let path = fields.next().filter(|path| path.starts_with('/'))?;
            let options = fields.next()?;
            (root == source && options.split(',').any(|option| option == "ro"))
                .then(|| Self::path(Some(path), "system file"))
        })
    }

    /// Returns the complete device filesystem, including a container's
    /// tmpfs populated with device nodes.
    pub async fn devfs(&self) -> Result<Option<PathBuf>> {
        if let Some(directory) = self.roots("devtmpfs").next() {
            return Self::path(Some(directory), "devtmpfs").map(Some);
        }
        for directory in self.roots("tmpfs") {
            let directory = Self::path(Some(directory), "tmpfs")?;
            match fs::statx(&directory.join("null")).await {
                // S_IFMT and S_IFCHR from the mode returned by statx.
                Ok(meta) if meta.mode & 0o170000 == 0o020000 => {
                    return Ok(Some(directory));
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::NotFound | ErrorKind::PermissionDenied
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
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

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::Mounts;

    #[test]
    fn sysfs_uses_the_complete_kernel_mount() {
        let bind = "2 0 0:3 /class/block /block-devices rw - sysfs sysfs rw";
        let other = "3 0 0:4 / /sys rw - tmpfs tmpfs rw";
        for entry in [bind, other] {
            assert!(Mounts(entry.as_bytes().into()).sysfs().is_err());
        }
        let table = alloc::format!(
            "{bind}\n{other}\n1 0 0:3 / /kernel\\040files rw - sysfs sysfs rw"
        );
        let mounts = Mounts(table.into_bytes());
        assert_eq!(mounts.sysfs().unwrap().to_string(), "/kernel files");
    }

    #[test]
    fn read_only_file_mounts_use_the_visible_path() {
        let table = b"1 0 0:3 /etc/machine-id /host/id rw - ext4 /dev/root rw\n\
                      4 0 0:3 /etc /host\\040etc ro - ext4 /dev/root rw\n\
                      5 0 0:3 /etc /host/rw rw - ext4 /dev/root rw\n\
                      2 0 0:3 /etc/machine-id /host\\040files/id ro - ext4 /dev/root rw\n\
                      3 0 0:3 /other/machine-id /host/other ro - ext4 /dev/root rw";
        let mounts = Mounts(table.as_slice().into());
        let mut paths = mounts.read_only_file_mounts("/etc/machine-id");
        assert_eq!(
            paths.next().unwrap().unwrap().to_string(),
            "/host files/id"
        );
        assert_eq!(
            paths.next().unwrap().unwrap().to_string(),
            "/host etc/machine-id"
        );
        assert!(paths.next().is_none());
    }

    #[test]
    fn read_only_file_mounts_try_closest_ancestor_first() {
        let table = b"1 0 0:3 /var /host/var ro - ext4 /dev/root rw\n\
                      2 0 0:3 /var/lib /host/lib ro - ext4 /dev/root rw\n\
                      3 0 0:3 / /host/root ro - ext4 /dev/root rw\n\
                      4 0 0:3 /var/lib/db /host/db ro - ext4 /dev/root rw";
        let mounts = Mounts(table.as_slice().into());
        let mut paths =
            mounts.read_only_file_mounts("/var/lib/dbus/machine-id");
        assert_eq!(
            paths.next().unwrap().unwrap().to_string(),
            "/host/lib/dbus/machine-id"
        );
        assert_eq!(
            paths.next().unwrap().unwrap().to_string(),
            "/host/var/lib/dbus/machine-id"
        );
        assert!(paths.next().is_none());
    }
}
