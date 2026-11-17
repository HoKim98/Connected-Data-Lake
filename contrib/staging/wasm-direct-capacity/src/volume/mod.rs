//! The volumes of the machine and their space.

mod consts;

use alloc::{string::String, vec::Vec};

use wasm_direct_core::result::Result;

// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다." and
// "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나 파일시스템 등록,
// 설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가 없어야 한다."
/// One volume of the machine a program runs on: the name of its device, the
/// directory it stands at, and its total and free bytes. The volumes are the
/// mounts of devices on Linux, one per device, the local volumes the system
/// shows on macOS, and the drives of fixed disks on Windows.
#[derive(Clone, Debug)]
pub struct Volume {
    available: u64,
    mount_point: String,
    name: String,
    total: u64,
}

impl Volume {
    /// Reads every volume of the machine with its space at this call.
    pub async fn list() -> Result<Vec<Self>> {
        Self::machine().await
    }

    /// The bytes of the volume free for the program.
    pub const fn available(&self) -> u64 {
        self.available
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
}

cfg_select! {
    target_os = "linux" => {
        use wasm_direct_core::{
            builtins::pipe,
            error::bail,
            fd::AsRawFd,
            fs::{File, FileOptions},
            path::PathBuf,
            primitive::U64Primitive,
        };

        use crate::os::linux::statfs;

        use self::consts::{
            AVAILABLE, BLOCKS, DEVICE, ESCAPES, FIELD, FRAGMENT, MOUNTS, PAGE,
            WORDS,
        };

        impl Volume {
            /// Answers the first mount of each device in
            /// `/proc/self/mounts` with the space statfs(2) answers for its
            /// mount point.
            async fn machine() -> Result<Vec<Self>> {
                let mounts = Self::mounts().await?;
                let mut volumes = Vec::<Self>::new();
                for line in mounts.lines() {
                    let mut fields = line.split(FIELD);
                    let source = fields.next().unwrap_or_default();
                    let Some(name) = source.strip_prefix(DEVICE) else {
                        continue;
                    };
                    if volumes.iter().any(|volume| volume.name == name) {
                        continue;
                    }
                    let point = String::from(fields.next().unwrap_or_default());
                    let point = ESCAPES.iter().fold(point, |point, escape| {
                        point.replace(escape.0, escape.1)
                    });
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
                    volumes.push(Self {
                        available: status[AVAILABLE].saturating_mul(block),
                        mount_point: point,
                        name: String::from(name),
                        total: status[BLOCKS].saturating_mul(block),
                    });
                }
                Ok(volumes)
            }

            /// Reads the whole of `/proc/self/mounts` through eDMA reads of
            /// one page each up to the read that answers zero bytes, since
            /// its statx size of zero leaves each read to its count.
            async fn mounts() -> Result<String> {
                let options = FileOptions::default().read_only();
                let path = PathBuf::try_new(MOUNTS)?;
                let file = File::open(&path, options).await?;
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
        use core::{ffi::c_int, ptr};

        use wasm_direct_core::error::bail;

        use crate::os::macos::getfsstat;

        use self::consts::{
            AVAILABLE, BLOCKS, BROWSE, BSIZE, DEVICE, FLAGS, FROM, LOCAL, LOW,
            NOWAIT, ON, WORDS,
        };

        impl Volume {
            /// Answers the local volumes that the system shows, out of every
            /// mounted file system that getfsstat(2) answers.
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
                let mut volumes = Vec::new();
                for record in &records {
                    let flags = record[FLAGS];
                    if flags & LOCAL == 0 || flags & BROWSE != 0 {
                        continue;
                    }
                    let from = Self::text(&record[FROM])?;
                    let name = from.strip_prefix(DEVICE).unwrap_or(&from);
                    let block = record[BSIZE] & LOW;
                    volumes.push(Self {
                        available: record[AVAILABLE].saturating_mul(block),
                        mount_point: Self::text(&record[ON])?,
                        name: String::from(name),
                        total: record[BLOCKS].saturating_mul(block),
                    });
                }
                Ok(volumes)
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
        use wasm_direct_core::error::bail;

        use crate::os::windows::{
            GetDiskFreeSpaceExA, GetDriveTypeA, GetLogicalDrives,
        };

        use self::consts::{FIXED, LETTER, LETTERS, NAME, POINT, ROOT};

        impl Volume {
            /// Answers each drive of a fixed disk with the space that
            /// GetDiskFreeSpaceExA answers for its root directory.
            async fn machine() -> Result<Vec<Self>> {
                // SAFETY: the call takes no pointer.
                let drives = unsafe { GetLogicalDrives() };
                let mut volumes = Vec::new();
                for (bit, letter) in LETTERS.enumerate() {
                    if drives >> bit & 1 == 0 {
                        continue;
                    }
                    let mut root = ROOT;
                    root[LETTER] = letter;
                    let at = root.as_ptr().cast();
                    // SAFETY: `root` ends in NUL.
                    if unsafe { GetDriveTypeA(at) } != FIXED {
                        continue;
                    }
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
                        let letter = char::from(letter);
                        bail!(NotFound, "drive {letter}, status {stated}");
                    }
                    let point = String::from_utf8(root[..POINT].to_vec())?;
                    let name = String::from(&point[..NAME]);
                    volumes.push(Self {
                        available,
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
    /// once, standing at a directory, with some bytes and at most those
    /// bytes free, and a second read answers the same volumes.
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
                assert_ne!(volume.total(), 0);
                assert!(volume.available() <= volume.total());
                let named =
                    volumes.iter().filter(|v| v.name() == volume.name());
                assert_eq!(named.count(), 1);
            }
            let names = |volumes: &[Volume]| {
                let names = volumes.iter().map(|volume| {
                    let name = String::from(volume.name());
                    (name, String::from(volume.mount_point()))
                });
                names.collect::<Vec<_>>()
            };
            let again = Volume::list().await.unwrap();
            assert_eq!(names(&again), names(&volumes));
        })
    }
}
