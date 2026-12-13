//! The volumes of the machine and their space.

mod consts;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    futures::{Stream, stream},
    result::Result,
};

use self::consts::{DASH, DASHES};

// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다." and
// "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나 파일시스템 등록,
// 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다." and
// "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는 경우 그
// 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한 물리적
// 값들을 활용해 재현가능한 UUID 를 사용하라."
/// One volume of the machine a program runs on: the identity of its file
/// system, the name of its device, the directory it stands at, and its total
/// and free bytes. The volumes are the mounts of devices with an identity on
/// Linux, one per device, the local volumes the system shows on macOS, and
/// the drives of fixed disks on Windows.
#[derive(Clone, Debug)]
pub struct Volume {
    available: u64,
    id: u128,
    mount_point: String,
    name: String,
    total: u64,
}

impl Volume {
    /// Reads every volume of the machine with its space at this call.
    pub async fn list() -> Result<Vec<Self>> {
        Self::machine().await
    }

    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가 없어야
    // 한다." and "아무 요청이 없는 상태에서는 프로세서 사용량이 0에 가까워야
    // 한다."
    /// The changes of the volumes of the machine: one `Ok` at each batch of
    /// mounts and unmounts after the item before it, read from the notices
    /// of the mount namespace of the program on Linux and from the mount
    /// notices of notify(3) on macOS, and on a fault one `Err` after which
    /// the stream stays pending; the stream never ends, and it stays pending
    /// where the system hands no such notice to a program, such as on
    /// Windows, where the changes reach a window of the session of the user
    /// as `WM_DEVICECHANGE`.
    pub fn changes() -> impl Stream<Item = Result<()>> {
        cfg_select! {
            any(target_os = "linux", target_os = "macos") => {
                stream::unfold(None, Self::change)
            }
            _ => stream::pending(),
        }
    }

    /// The bytes of the volume free for the program.
    pub const fn available(&self) -> u64 {
        self.available
    }

    /// The identity of the volume, the 128 bits of its UUID: the UUID of
    /// its file system on Linux (a shorter serial such as that of FAT or
    /// NTFS in its low bits) and on macOS, the GUID of its volume on
    /// Windows.
    pub const fn id(&self) -> u128 {
        self.id
    }

    /// The directory the volume stands at, such as `/` or `C:\`.
    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    /// The name of the device of the volume, such as `nvme0n1p2`,
    /// `disk1s1` or `C:`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The bytes of the volume.
    pub const fn total(&self) -> u64 {
        self.total
    }

    /// The identity of the volume in the UUID form of RFC 9562 clause 4,
    /// 32 lowercase hexadecimal digits in the groups `8-4-4-4-12`, the name
    /// a resource of the volume takes.
    pub fn uuid(&self) -> String {
        let mut uuid = format!("{:032x}", self.id);
        for dash in DASHES.into_iter().rev() {
            uuid.insert(dash, DASH);
        }
        uuid
    }
}

cfg_select! {
    target_os = "linux" => {
        use alloc::string::ToString;
        use core::future;

        use wasm_direct_core::{
            builtins::{self, pipe},
            error::{Error, ErrorKind, bail},
            fd::{AsRawFd, FromRawFd, OwnedFd},
            fs::{File, FileOptions, FileType},
            futures::TryStreamExt,
            path::PathBuf,
            primitive::U64Primitive,
        };

        use crate::os::linux::{fanotify_init, fanotify_mark, statfs};

        use wasm_direct_host::{host::Host, mounts::Mounts};

        use self::consts::{
            AVAILABLE, BLOCKS, ESCAPES, FIELD, FRAGMENT, GROUP, HERE,
            IDENTITIES, MARK, MOUNTS, MOUNTS_CHANGED, NAMESPACE, NOTICE_FILES,
            PAGE, RADIX, ROOT, ROOT_MARK, WORDS,
        };

        impl Volume {
            /// Answers the first mount of each device in the process mount
            /// table that carries a udev UUID, with the space statfs(2)
            /// answers for its mount point. A machine without udev answers
            /// its root alone, named after the source of its mount, under
            /// the identity of the machine that names its controller with
            /// `ROOT_MARK`, the same at each start.
            async fn machine() -> Result<Vec<Self>> {
                let table = Mounts::read().await?;
                let mounts = Self::text(&table.procfs()?.join(MOUNTS)).await?;
                let devfs = table.devfs().await?;
                let identities = match &devfs {
                    Some(devfs) => {
                        Self::identities(&devfs.join(IDENTITIES)).await?
                    }
                    None => Vec::new(),
                };
                let prefix = devfs.as_ref().map(|path| {
                    let path = path.to_string();
                    format!("{}/", path.trim_end_matches('/'))
                });
                let device_name = |path: &str| {
                    prefix.as_ref().and_then(|prefix| {
                        path.strip_prefix(prefix.as_str()).map(String::from)
                    })
                };
                let decode = |field: &str| {
                    ESCAPES.iter().fold(String::from(field), |text, escape| {
                        text.replace(escape.0, escape.1)
                    })
                };
                let mut volumes = Vec::<Self>::new();
                for line in mounts.lines() {
                    let mut fields = line.split(FIELD);
                    let source = decode(fields.next().unwrap_or_default());
                    let Some(name) = device_name(&source) else {
                        continue;
                    };
                    if volumes.iter().any(|volume| volume.name == name) {
                        continue;
                    }
                    let Some(id) = Self::identity(&source, &identities).await?
                    else {
                        continue;
                    };
                    let point = decode(fields.next().unwrap_or_default());
                    volumes.push(Self::spaced(point, name, id)?);
                }
                // 교시: "DGX Spark 37 등 컨테이너 데스크톱 환경에서도 동작해야
                // 한다."
                if identities.is_empty() {
                    let id = Host::read().await?.id() ^ ROOT_MARK;
                    let source = mounts.lines().find_map(|line| {
                        let mut fields = line.split(FIELD);
                        let source = fields.next()?;
                        (fields.next()? == ROOT).then_some(source)
                    });
                    let source = decode(source.unwrap_or(ROOT));
                    let name = device_name(&source).unwrap_or(source);
                    let point = String::from(ROOT);
                    volumes.push(Self::spaced(point, name, id)?);
                }
                Ok(volumes)
            }

            /// The volume `name` of the identity `id` at the mount point
            /// `point`, with the space statfs(2) answers for that point.
            fn spaced(point: String, name: String, id: u128) -> Result<Self> {
                let path = PathBuf::try_new(point.as_str())?;
                let mut status = [0_u64; WORDS];
                // SAFETY: `path` ends in NUL and `status` holds the 120
                // bytes of a `struct statfs`.
                let stated = unsafe {
                    statfs(path.as_ptr(), status.as_mut_ptr().cast())
                };
                if stated != 0 {
                    bail!(NotFound, "volume {point:?}, status {stated}");
                }
                let block = status[FRAGMENT];
                Ok(Self {
                    available: status[AVAILABLE].saturating_mul(block),
                    id,
                    mount_point: point,
                    name,
                    total: status[BLOCKS].saturating_mul(block),
                })
            }

            /// Takes the next change of the volumes from `notices`: a first
            /// turn opens the notices of the mount namespace, and each turn
            /// waits on one eDMA read of a batch of them; a fault answers
            /// once and leaves every later turn pending.
            async fn change(
                notices: Option<Option<OwnedFd>>,
            ) -> Option<(Result<()>, Option<Option<OwnedFd>>)> {
                let notices = match notices {
                    None => Self::notices().await,
                    Some(Some(notices)) => Ok(notices),
                    Some(None) => future::pending().await,
                };
                let read = match notices {
                    Ok(notices) => {
                        let mut batch = Vec::<u8>::new();
                        let fd = notices.as_raw_fd();
                        let read = pipe::read(fd, &mut batch, PAGE, true);
                        read.await.map(|_| notices)
                    }
                    Err(error) => Err(error),
                };
                Some(match read {
                    Ok(notices) => (Ok(()), Some(Some(notices))),
                    Err(error) => (Err(error), Some(None)),
                })
            }

            /// Opens a notification group of the mounts and unmounts of the
            /// mount namespace of the program (fanotify(7)).
            async fn notices() -> Result<OwnedFd> {
                let procfs = Mounts::read().await?.procfs()?;
                let namespace = procfs.join(NAMESPACE);
                // SAFETY: fanotify_init(2) takes two words of flags.
                let fd = unsafe { fanotify_init(GROUP, NOTICE_FILES) };
                if fd < 0 {
                    return Err(Error::last_os_error());
                }
                // SAFETY: `fd` names the group fanotify_init(2) made, owned
                // from here on.
                let notices = unsafe { OwnedFd::from_raw_fd(fd) }?;
                // SAFETY: `namespace` ends in NUL.
                let marked = unsafe {
                    let path = namespace.as_ptr();
                    fanotify_mark(fd, MARK, MOUNTS_CHANGED, HERE, path)
                };
                if marked != 0 {
                    return Err(Error::last_os_error());
                }
                Ok(notices)
            }

            /// Answers each link of the UUID directory as the device it
            /// names and its own name, the identity of the file system of
            /// that device; a machine without that directory, such as a
            /// container without udev, answers zero links.
            async fn identities(
                directory: &PathBuf,
            ) -> Result<Vec<(String, String)>> {
                let listed =
                    match builtins::fs_stream::listdir(directory).await {
                        Ok(entries) => entries.try_collect().await,
                        Err(error) => Err(error),
                    };
                let entries: Vec<_> = match listed {
                    Ok(entries) => entries,
                    Err(error)
                        if matches!(error.kind(), ErrorKind::NotFound) =>
                    {
                        return Ok(Vec::new());
                    }
                    Err(error) => return Err(error),
                };
                let mut identities = Vec::with_capacity(entries.len());
                for entry in &entries {
                    if !matches!(entry.ty(), FileType::Symlink) {
                        continue;
                    }
                    let name = entry.name().unwrap_or_default();
                    let name = name.to_string_lossy().into_owned();
                    let link = directory.join(&name);
                    let device = builtins::fs::read_link(&link).await?;
                    let device = device.file_name().unwrap_or_default();
                    identities.push((String::from(device), name));
                }
                Ok(identities)
            }

            /// Answers the 128 bits of the hexadecimal digits of the identity
            /// of the device `source` names, the device itself or the one
            /// its link names (`/dev/mapper/<name>`), a UUID of 32 digits as
            /// it stands and a shorter serial (FAT, NTFS) in its low bits, or
            /// `None` for a device without an identity, such as the loop
            /// device of a squashfs image, and for a device without a node
            /// here, such as the source of a bind mount in a container.
            async fn identity(
                source: &str,
                identities: &[(String, String)],
            ) -> Result<Option<u128>> {
                let path = PathBuf::try_new(source)?;
                let device = match builtins::fs::read_link(&path).await {
                    Ok(target) => {
                        String::from(target.file_name().unwrap_or_default())
                    }
                    Err(error)
                        if matches!(error.kind(), ErrorKind::InvalidInput) =>
                    {
                        String::from(path.file_name().unwrap_or_default())
                    }
                    Err(error)
                        if matches!(error.kind(), ErrorKind::NotFound) =>
                    {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                };
                let found = identities.iter().find(|(name, _)| *name == device);
                let Some((_, identity)) = found else {
                    return Ok(None);
                };
                let digits = identity.replace(DASH, "");
                let id = u128::from_str_radix(&digits, RADIX);
                let id = id.map_err(|error| {
                    Error::InvalidData(format_args!("{identity:?}: {error}"))
                })?;
                Ok(Some(id))
            }

            /// Reads the whole of the file `path`, such as
            /// `/proc/self/mounts`, through eDMA reads of one page each up to
            /// the read that answers zero bytes, since the statx size of zero
            /// of a file of procfs leaves each read to its count.
            async fn text(path: &PathBuf) -> Result<String> {
                let options = FileOptions::default().read_only();
                let file = File::open(path, options).await?;
                let mut text = Vec::new();
                let mut offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = loop {
                    match pipe::pread(fd, offset, &mut text, PAGE, nonblock)
                        .await
                    {
                        Ok(0) => break Ok(()),
                        Ok(read) => offset += read.to_i64(),
                        Err(error) => break Err(error),
                    }
                };
                file.close().await?;
                read?;
                Ok(String::from_utf8(text)?)
            }
        }
    }
    target_os = "macos" => {
        use alloc::vec;
        use core::{ffi::c_int, future, ptr};

        use wasm_direct_core::{
            builtins::pipe,
            error::bail,
            fd::{AsRawFd, FromRawFd, OwnedFd},
            path::PathBuf,
        };

        use crate::os::macos::{
            getattrlist, getfsstat, ioctl, notify_register_file_descriptor,
        };

        use self::consts::{
            ATTRIBUTES, AVAILABLE, BLOCKS, BROWSE, BSIZE, DEVFS, FLAGS, FROM,
            FS_TYPE, IDENTITY, LOCAL, LOW, MOUNTED, NEW, NONBLOCK, NONBLOCKING,
            NOWAIT, ON, PAGE, REGISTERED, REPLY, REUSE, UNMOUNTED, WORDS,
        };

        impl Volume {
            /// Answers the local volumes that the system shows, out of every
            /// mounted file system that getfsstat(2) answers, each with the
            /// UUID of its volume that getattrlist(2) answers.
            async fn machine() -> Result<Vec<Self>> {
                // SAFETY: a null buffer asks for the count alone.
                let count = unsafe { getfsstat(ptr::null_mut(), 0, NOWAIT) };
                let Ok(count) = usize::try_from(count) else {
                    bail!(NotFound, "file systems, status {count}");
                };
                let mut records = vec![[0_u64; WORDS]; count];
                let size = size_of_val(records.as_slice());
                let Ok(size) = c_int::try_from(size) else {
                    bail!(InvalidData, "file systems of {size} bytes");
                };
                let at = records.as_mut_ptr().cast();
                // SAFETY: `records` holds `size` bytes of `struct statfs`.
                let filled = unsafe { getfsstat(at, size, NOWAIT) };
                let Ok(filled) = usize::try_from(filled) else {
                    bail!(NotFound, "file systems, status {filled}");
                };
                records.truncate(filled);
                let mut devices = Vec::new();
                for record in &records {
                    if Self::text(&record[FS_TYPE])? == DEVFS {
                        let directory = Self::text(&record[ON])?;
                        devices.push(format!("{}/", directory.trim_end_matches('/')));
                    }
                }
                let mut volumes = Vec::new();
                for record in &records {
                    let flags = record[FLAGS];
                    if flags & LOCAL == 0 || flags & BROWSE != 0 {
                        continue;
                    }
                    let from = Self::text(&record[FROM])?;
                    let name = devices
                        .iter()
                        .find_map(|directory| from.strip_prefix(directory.as_str()))
                        .unwrap_or(&from);
                    let block = record[BSIZE] & LOW;
                    let point = Self::text(&record[ON])?;
                    let path = PathBuf::try_new(point.as_str())?;
                    let mut list = ATTRIBUTES;
                    let mut reply = [0_u8; REPLY];
                    // SAFETY: `path` ends in NUL, `list` holds a `struct
                    // attrlist` and `reply` holds `REPLY` bytes.
                    let stated = unsafe {
                        getattrlist(
                            path.as_ptr(),
                            &mut list,
                            reply.as_mut_ptr().cast(),
                            REPLY,
                            0,
                        )
                    };
                    if stated != 0 {
                        bail!(NotFound, "volume {point:?}, status {stated}");
                    }
                    let mut id = [0; size_of::<u128>()];
                    id.copy_from_slice(&reply[IDENTITY]);
                    volumes.push(Self {
                        available: record[AVAILABLE].saturating_mul(block),
                        id: u128::from_be_bytes(id),
                        mount_point: point,
                        name: String::from(name),
                        total: record[BLOCKS].saturating_mul(block),
                    });
                }
                Ok(volumes)
            }

            /// Takes the next change of the volumes from `notices`: a first
            /// turn opens the mount notices of notify(3), and each turn
            /// waits on one eDMA read of a batch of them; a fault answers
            /// once and leaves every later turn pending.
            async fn change(
                notices: Option<Option<OwnedFd>>,
            ) -> Option<(Result<()>, Option<Option<OwnedFd>>)> {
                let notices = match notices {
                    None => Self::notices(),
                    Some(Some(notices)) => Ok(notices),
                    Some(None) => future::pending().await,
                };
                let read = match notices {
                    Ok(notices) => {
                        let mut batch = Vec::<u8>::new();
                        let fd = notices.as_raw_fd();
                        let read = pipe::read(fd, &mut batch, PAGE, true);
                        read.await.map(|_| notices)
                    }
                    Err(error) => Err(error),
                };
                Some(match read {
                    Ok(notices) => (Ok(()), Some(Some(notices))),
                    Err(error) => (Err(error), Some(None)),
                })
            }

            /// Opens one descriptor of the mount and unmount notices of
            /// notify(3) (notify_register_file_descriptor(3)) in the
            /// nonblocking mode (`NONBLOCK`), so its eDMA read waits in the
            /// kqueue kind and leaves the runtime thread to every other work.
            fn notices() -> Result<OwnedFd> {
                let mut fd = c_int::default();
                let mut token = c_int::default();
                // SAFETY: `MOUNTED` ends in NUL, and `fd` and `token` take
                // one word each.
                let status = unsafe {
                    let name = MOUNTED.as_ptr();
                    notify_register_file_descriptor(
                        name, &mut fd, NEW, &mut token,
                    )
                };
                if status != REGISTERED {
                    bail!(Unsupported, "mount notices, status {status}");
                }
                // SAFETY: `fd` names the descriptor notify(3) made, owned
                // from here on.
                let notices = unsafe { OwnedFd::from_raw_fd(fd) }?;
                // SAFETY: `UNMOUNTED` ends in NUL, and `fd` names the
                // descriptor of the mount notices that `REUSE` shares.
                let status = unsafe {
                    let name = UNMOUNTED.as_ptr();
                    notify_register_file_descriptor(
                        name, &mut fd, REUSE, &mut token,
                    )
                };
                if status != REGISTERED {
                    bail!(Unsupported, "unmount notices, status {status}");
                }
                let mut on = NONBLOCKING;
                // SAFETY: `on` holds the one int `NONBLOCK` reads, and lives
                // through the call.
                if unsafe { ioctl(fd, NONBLOCK, &raw mut on) } < 0 {
                    bail!(Unsupported, "nonblocking notices");
                }
                Ok(notices)
            }

            /// The text of the name that `words` hold up to its NUL.
            fn text(words: &[u64]) -> Result<String> {
                let bytes = words.iter().flat_map(|word| word.to_ne_bytes());
                let bytes = bytes.take_while(|byte| *byte != 0).collect();
                Ok(String::from_utf8(bytes)?)
            }
        }
    }
    windows => {
        use alloc::vec;
        use core::ptr;

        use wasm_direct_core::{
            error::{Error, bail},
            primitive::ShortPrimitive,
        };

        use crate::os::windows::{
            GetDiskFreeSpaceExA, GetDriveTypeA, GetLogicalDriveStringsA,
            GetVolumeNameForVolumeMountPointA,
        };

        use self::consts::{FIXED, GUID, RADIX, VOLUME};

        impl Volume {
            /// Answers each drive of a fixed disk with the space that
            /// GetDiskFreeSpaceExA answers for its root directory and the
            /// GUID of its volume that GetVolumeNameForVolumeMountPointA
            /// answers; a drive that names no volume of its own, such as a
            /// drive of `subst` over a directory of another drive, stays out
            /// of the list.
            async fn machine() -> Result<Vec<Self>> {
                // SAFETY: Zero size queries the buffer length.
                let mut size =
                    unsafe { GetLogicalDriveStringsA(0, ptr::null_mut()) };
                let mut roots = Vec::new();
                loop {
                    if size == 0 {
                        return Ok(Vec::new());
                    }
                    roots.resize(size.to_usize(), 0_u8);
                    // SAFETY: The buffer provides size writable bytes.
                    let length = unsafe {
                        GetLogicalDriveStringsA(size, roots.as_mut_ptr().cast())
                    };
                    if length == 0 {
                        return Ok(Vec::new());
                    }
                    if length < size {
                        roots.truncate(length.to_usize());
                        break;
                    }
                    size = length;
                }
                let mut volumes = Vec::new();
                for root in roots.split_inclusive(|&byte| byte == 0) {
                    let Some(point) = root.strip_suffix(&[0]) else {
                        bail!(InvalidData, "unterminated drive root");
                    };
                    if point.is_empty() {
                        continue;
                    }
                    let at = root.as_ptr().cast();
                    // SAFETY: `root` ends in NUL.
                    if unsafe { GetDriveTypeA(at) } != FIXED {
                        continue;
                    }
                    let mut volume = vec![0_u8; VOLUME.to_usize()];
                    let named = volume.as_mut_ptr().cast();
                    // SAFETY: `root` ends in NUL and `volume` holds `VOLUME`
                    // bytes.
                    if unsafe {
                        GetVolumeNameForVolumeMountPointA(at, named, VOLUME)
                    } == 0
                    {
                        continue;
                    }
                    let point = String::from_utf8(point.to_vec())?;
                    let (mut available, mut total, mut free) = (0, 0, 0);
                    // SAFETY: `root` ends in NUL and the three counts outlive
                    // the call.
                    let stated = unsafe {
                        GetDiskFreeSpaceExA(
                            at,
                            &mut available,
                            &mut total,
                            &mut free,
                        )
                    };
                    if stated == 0 {
                        bail!(NotFound, "drive {point}, status {stated}");
                    }
                    let guid = String::from_utf8(volume[GUID].to_vec())?;
                    let digits = guid.replace(DASH, "");
                    let id = u128::from_str_radix(&digits, RADIX);
                    let id = id.map_err(|error| {
                        Error::InvalidData(format_args!("{guid:?}: {error}"))
                    })?;
                    let name = String::from(point.trim_end_matches('\\'));
                    volumes.push(Self {
                        available,
                        id,
                        mount_point: point,
                        name,
                        total,
                    });
                }
                Ok(volumes)
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use alloc::{string::String, vec::Vec};

    use wasm_direct_core::{RuntimeBuilder, default::TryDefault};

    use super::Volume;

    /// On every platform the machine holds at least one volume, each named
    /// once with an identity of its own, standing at a directory, with some
    /// bytes and at most those bytes free, and a second read answers the
    /// same volumes with the same identities.
    #[test]
    fn volumes_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let volumes = Volume::list().await.unwrap();
            assert!(!volumes.is_empty());
            for volume in &volumes {
                assert!(!volume.name().is_empty());
                assert!(!volume.mount_point().is_empty());
                assert_ne!(volume.id(), 0);
                assert_ne!(volume.total(), 0);
                assert!(volume.available() <= volume.total());
                let named =
                    volumes.iter().filter(|v| v.name() == volume.name());
                assert_eq!(named.count(), 1);
                let known = volumes.iter().filter(|v| v.id() == volume.id());
                assert_eq!(known.count(), 1);
            }
            let names = |volumes: &[Volume]| {
                let names = volumes.iter().map(|volume| {
                    let name = String::from(volume.name());
                    (name, String::from(volume.mount_point()), volume.id())
                });
                names.collect::<Vec<_>>()
            };
            let again = Volume::list().await.unwrap();
            assert_eq!(names(&again), names(&volumes));
        })
    }

    /// The UUID form writes the 128 bits of the identity as 32 lowercase
    /// hexadecimal digits with their leading zeros in the groups
    /// `8-4-4-4-12`, the lowest identity and the highest included.
    #[test]
    fn uuid_forms() {
        let volume = |id| Volume {
            available: u64::MIN,
            id,
            mount_point: String::new(),
            name: String::new(),
            total: u64::MIN,
        };
        let forms = [
            (u128::MIN, "00000000-0000-0000-0000-000000000000"),
            (1, "00000000-0000-0000-0000-000000000001"),
            (
                0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
                "01234567-89ab-cdef-0123-456789abcdef",
            ),
            (u128::MAX, "ffffffff-ffff-ffff-ffff-ffffffffffff"),
        ];
        for (id, form) in forms {
            assert_eq!(volume(id).uuid(), form);
        }
    }

    cfg_select! {
        target_os = "linux" => {
            /// A device without a node here.
            const ABSENT: &str = "/dev/data-pond-absent";

            /// The name of that device in a link of `/dev/disk/by-uuid`.
            const NAME: &str = "data-pond-absent";

            /// The identity that link carries.
            const UUID: &str = "0f0e0d0c-0b0a-0908-0706-050403020100";

            /// A mount whose source device has no node here, such as the
            /// source of a bind mount in a container, carries no identity,
            /// even when a link of `/dev/disk/by-uuid` names that device.
            #[test]
            fn a_device_without_a_node() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let identities = [(String::from(NAME), String::from(UUID))];
                    let id = Volume::identity(ABSENT, &identities).await;
                    assert_eq!(id.unwrap(), None);
                })
            }
        }
        _ => {}
    }
}
