//! The identity and the name of the host.

mod consts;

use alloc::string::String;

use wasm_direct_core::{error::Error, result::Result};

use self::consts::RADIX;

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한
// 물리적 값들을 활용해 재현가능한 UUID 를 사용하라." and "해당 UUID 는 당연히
// 머신별 고유값이어야 한다."
/// The host a program runs on: the 128-bit identity that the operating
/// system keeps for the machine (`/etc/machine-id` on Linux, the hardware
/// UUID on macOS, `MachineGuid` on Windows) and the host name reported by
/// the operating system. A Linux installation whose `/etc/machine-id`
/// stands absent or holds no identity of its own (empty, `uninitialized` of
/// machine-id(5), or the null or the all-ones identity a container image
/// carries for every container of it) looks up the identity supplied by the
/// service in its credentials directory or a read-only mount. Without a
/// service identity it takes the lowest permanent hardware address of its
/// network devices in the low 48 bits, the same at
/// every start, and one whose network carries no device of its own, as a
/// container of a bridge network, takes the lowest serial number of its NVMe
/// drives, six bits a character.
#[derive(Clone, Debug)]
pub struct Host {
    id: u128,
    name: String,
}

impl Host {
    /// Reads the identity of the machine and its host name once.
    /// On Linux, the service can set `WASM_DIRECT_MACHINE_ID_FILE` to the
    /// absolute path of its machine ID file.
    pub async fn read() -> Result<Self> {
        let (digits, name) = Self::machine().await?;
        let id = u128::from_str_radix(digits.trim_end(), RADIX);
        let id =
            id.map_err(|error| Error::InvalidData(format_args!("{error}")))?;
        let name = String::from(name.trim_end());
        Ok(Self { id, name })
    }

    /// The identity of the machine, the 128 bits of its UUID.
    pub const fn id(&self) -> u128 {
        self.id
    }

    /// The host name of the machine, without blanks after it.
    pub fn name(&self) -> &str {
        &self.name
    }
}

cfg_select! {
    target_os = "linux" => {
        use alloc::{format, vec::Vec};

        use wasm_direct_core::{
            builtins::{self, pipe},
            error::{ErrorKind, bail},
            fd::AsRawFd,
            fs::{self, File, FileOptions, FileType},
            futures::TryStreamExt,
            path::PathBuf,
        };

        use crate::{mounts::Mounts, os::linux};

        use self::consts::{
            ADDRESS, ASSIGNED, CODE, COLON, DEVICE, EUI48, LIMIT, MACHINE_ID,
            NETWORK, NVME, PERMANENT, PLACEHOLDERS, PRINTABLE, SERIAL,
        };

        impl Host {
            /// Reads the installed, service-provided or physical identity
            /// and the host name reported by the kernel.
            async fn machine() -> Result<(String, String)> {
                let mounts = Mounts::read().await;
                let environment = match mounts.as_ref().ok() {
                    Some(mounts) => Self::environment(mounts).await,
                    None => Ok(Vec::new()),
                };
                if let Some(path) = environment.as_ref().ok().and_then(|env| {
                    Self::environment_value(
                        env,
                        b"WASM_DIRECT_MACHINE_ID_FILE=",
                    )
                }) {
                    if !path.starts_with(b"/") {
                        bail!(
                            InvalidInput,
                            "the machine ID file must be an absolute path"
                        );
                    }
                    let path = PathBuf::try_new(path)?;
                    let Some(id) = Self::installed_id(&path).await? else {
                        bail!(
                            InvalidData,
                            "the configured machine ID file is missing or invalid"
                        );
                    };
                    return Ok((id, linux::hostname()?));
                }
                let id = PathBuf::try_new(MACHINE_ID)?;
                let id = match Self::installed_id(&id).await? {
                    Some(id) => id,
                    None => {
                        let mounts = mounts?;
                        match Self::service_id(&mounts, &environment?).await? {
                            Some(id) => id,
                            None => Self::physical(&mounts).await?,
                        }
                    }
                };
                Ok((id, linux::hostname()?))
            }

            async fn environment(mounts: &Mounts) -> Result<Vec<u8>> {
                let procfs = mounts.procfs()?;
                match Mounts::read_proc_file(&procfs.join("self/environ")).await
                {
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

            async fn installed_id(path: &PathBuf) -> Result<Option<String>> {
                match fs::read_to_string(path).await {
                    Ok(id) => Ok(Self::kept(&id).then_some(id)),
                    Err(error)
                        if matches!(error.kind(), ErrorKind::NotFound) =>
                    {
                        Ok(None)
                    }
                    Err(error) => Err(error),
                }
            }

            /// Reads the ID supplied by the service and checks its sources
            /// agree.
            async fn service_id(
                mounts: &Mounts,
                environment: &[u8],
            ) -> Result<Option<String>> {
                let mut observed = None;
                if let Some(directory) = Self::environment_value(
                    environment,
                    b"CREDENTIALS_DIRECTORY=",
                )
                .filter(|path| path.starts_with(b"/"))
                {
                    observed = Self::installed_id(
                        &PathBuf::try_new(directory)?.join("machine-id"),
                    )
                    .await?;
                }
                for path in mounts.read_only_file_mounts(MACHINE_ID) {
                    let path = path?;
                    if let Some(id) = Self::installed_id(&path).await? {
                        if observed.as_ref().is_some_and(|previous| {
                            !previous
                                .trim_end()
                                .eq_ignore_ascii_case(id.trim_end())
                        }) {
                            bail!(
                                InvalidData,
                                "The service machine IDs disagree"
                            );
                        }
                        observed = Some(id);
                    }
                }
                Ok(observed)
            }

            fn environment_value<'a>(
                environment: &'a [u8],
                key: &[u8],
            ) -> Option<&'a [u8]> {
                environment
                    .split(|&byte| byte == 0)
                    .find_map(|entry| entry.strip_prefix(key))
            }

            /// Whether the content `id` of `/etc/machine-id` names an
            /// identity of this machine: hexadecimal digits of a value beside
            /// the `PLACEHOLDERS`, so an empty file and `uninitialized`, which
            /// read as no value, and the identity an image hands every
            /// container of it read as no identity.
            fn kept(id: &str) -> bool {
                let value = u128::from_str_radix(id.trim_end(), RADIX);
                value.is_ok_and(|value| !PLACEHOLDERS.contains(&value))
            }

            /// Reads the kernel file `path` through one eDMA read of up to
            /// `LIMIT` bytes, since the statx size of a procfs or a sysfs
            /// file (zero or one page) leaves the read to its count.
            async fn kernel(path: &PathBuf) -> Result<String> {
                let options = FileOptions::default().read_only();
                let file = File::open(path, options).await?;
                let mut data = Vec::new();
                let offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, offset, &mut data, LIMIT, nonblock);
                let read = read.await;
                file.close().await?;
                read?;
                Ok(String::from_utf8(data)?)
            }

            /// Answers the 32 hexadecimal digits of the lowest permanent
            /// hardware address among the network interfaces that a
            /// device of the machine carries (a
            /// `device` link and `addr_assign_type` 0, `NET_ADDR_PERM` of
            /// netdevice.h), so the identity stands the same at every start;
            /// a machine with no such interface answers those of `drives`.
            async fn physical(mounts: &Mounts) -> Result<String> {
                let sysfs = mounts.sysfs()?;
                let directory = sysfs.join(NETWORK);
                let entries = builtins::fs_stream::listdir(&directory).await?;
                let entries: Vec<_> = entries.try_collect().await?;
                let mut lowest = u64::MAX;
                for entry in &entries {
                    if !matches!(entry.ty(), FileType::Symlink) {
                        continue;
                    }
                    let name = entry.name().unwrap_or_default();
                    let interface = directory.join(&name.to_string_lossy());
                    match builtins::fs::read_link(&interface.join(DEVICE)).await
                    {
                        Ok(_) => {}
                        Err(error)
                            if matches!(error.kind(), ErrorKind::NotFound) =>
                        {
                            continue;
                        }
                        Err(error) => return Err(error),
                    }
                    let assigned = interface.join(ASSIGNED);
                    if Self::kernel(&assigned).await?.trim_end() != PERMANENT {
                        continue;
                    }
                    let address =
                        Self::kernel(&interface.join(ADDRESS)).await?;
                    let digits = address.trim_end().replace(COLON, "");
                    // An address of another length, as the 20 bytes of an
                    // InfiniBand port, or of zero names no EUI-48 of the
                    // machine.
                    match u64::from_str_radix(&digits, RADIX) {
                        Ok(address)
                            if digits.len() == EUI48 && address != 0 =>
                        {
                            lowest = lowest.min(address);
                        }
                        _ => continue,
                    }
                }
                if lowest == u64::MAX {
                    return Self::drives(&sysfs).await;
                }
                Ok(format!("{lowest:032x}"))
            }

            /// Answers the 32 hexadecimal digits of the lowest serial number
            /// among the NVMe controllers of the sysfs mount, which every
            /// user reads, a container of a bridge network among them: each
            /// character of the trimmed serial, ASCII `PRINTABLE` and the 63
            /// after it with a small letter read as its capital, takes
            /// `CODE` bits of its own, so the 20 characters of the serial
            /// number of NVMe fit 128 bits whole, the identity names its
            /// drive and stands the same at every start; a serial of another
            /// character names no drive, and a machine with no named drive
            /// answers `NotFound`.
            async fn drives(sysfs: &PathBuf) -> Result<String> {
                let directory = sysfs.join(NVME);
                let entries = builtins::fs_stream::listdir(&directory).await?;
                let entries: Vec<_> = entries.try_collect().await?;
                let mut lowest = u128::MAX;
                for entry in &entries {
                    if !matches!(entry.ty(), FileType::Symlink) {
                        continue;
                    }
                    let name = entry.name().unwrap_or_default();
                    let controller = directory.join(&name.to_string_lossy());
                    let serial = Self::kernel(&controller.join(SERIAL)).await?;
                    let packed =
                        serial.trim().bytes().try_fold(0, |packed, byte| {
                            let code = byte
                                .to_ascii_uppercase()
                                .checked_sub(PRINTABLE);
                            let code =
                                code.filter(|&code| code >> CODE == 0)?;
                            Some(packed << CODE | u128::from(code))
                        });
                    if let Some(packed) = packed.filter(|&packed| packed != 0) {
                        lowest = lowest.min(packed);
                    }
                }
                if lowest == u128::MAX {
                    bail!(NotFound, "no permanent address and no NVMe serial");
                }
                Ok(format!("{lowest:032x}"))
            }
        }
    }
    target_os = "macos" => {
        use alloc::{format, vec};

        use wasm_direct_core::error::bail;

        use crate::os::macos::{gethostname, gethostuuid};

        use self::consts::{LIMIT, WAIT};

        impl Host {
            /// Answers the 32 hexadecimal digits of the hardware UUID through
            /// gethostuuid(2) and the host name through gethostname(3).
            async fn machine() -> Result<(String, String)> {
                let mut id = [0; size_of::<u128>()];
                let mut name = vec![0; LIMIT];
                // SAFETY: `id` holds the 16 bytes of a `uuid_t`, `name`
                // holds `LIMIT` bytes and `WAIT` outlives the call.
                let found = unsafe { gethostuuid(id.as_mut_ptr(), &WAIT) };
                // SAFETY: `name` holds `LIMIT` bytes.
                let named =
                    unsafe { gethostname(name.as_mut_ptr().cast(), LIMIT) };
                if found != 0 || named != 0 {
                    bail!(NotFound, "host identity {found}, host name {named}");
                }
                let end = name.iter().position(|byte| *byte == 0);
                name.truncate(end.unwrap_or(LIMIT));
                let id = format!("{:032x}", u128::from_be_bytes(id));
                Ok((id, String::from_utf8(name)?))
            }
        }
    }
    windows => {
        use alloc::vec;
        use core::{ffi::CStr, ptr};

        use wasm_direct_core::{error::bail, primitive::ShortPrimitive};

        use crate::os::windows::{RegGetValueA, hostname};

        use self::consts::{CRYPTOGRAPHY, DASH, GUID, LIMIT, MACHINE, STRING};

        impl Host {
            /// Reads the registered machine GUID and the active DNS host name.
            async fn machine() -> Result<(String, String)> {
                let id = Self::registry(CRYPTOGRAPHY, GUID)?.replace(DASH, "");
                Ok((id, hostname()?))
            }

            /// Reads the string value `value` of the key `key` under
            /// `HKEY_LOCAL_MACHINE`.
            fn registry(key: &CStr, value: &CStr) -> Result<String> {
                let mut data = vec![0; LIMIT.to_usize()];
                let mut size = LIMIT;
                let kind = ptr::null_mut();
                let (key, name) = (key.as_ptr(), value.as_ptr());
                let at = data.as_mut_ptr().cast();
                // SAFETY: both names end in NUL and `data` holds `size`
                // bytes.
                let status = unsafe {
                    RegGetValueA(
                        MACHINE, key, name, STRING, kind, at, &mut size,
                    )
                };
                if status != 0 {
                    bail!(
                        NotFound,
                        "registry value {value:?}, os error {status}"
                    );
                }
                data.truncate(size.to_usize().saturating_sub(1));
                Ok(String::from_utf8(data)?)
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{RuntimeBuilder, default::TryDefault};

    use super::Host;

    /// On every platform the host holds a nonzero identity and a host name
    /// without blanks around it, and a second read answers the same host.
    #[test]
    fn host_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let host = Host::read().await.unwrap();
            assert_ne!(host.id(), 0);
            assert!(!host.name().is_empty());
            assert_eq!(host.name().trim(), host.name());
            let again = Host::read().await.unwrap();
            assert_eq!((again.id(), again.name()), (host.id(), host.name()));
        })
    }

    cfg_select! {
        target_os = "linux" => {
            use wasm_direct_core::{
                builtins, error::ErrorKind, fs::FileType,
                futures::TryStreamExt, path::PathBuf,
            };

            use super::consts::NVME;

            /// The permanent hardware address of the machine answers 32
            /// digits of a nonzero identity within its low 48 bits, the same
            /// at a second read.
            #[test]
            fn physical_of_this_machine() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let digits = Host::physical().await.unwrap();
                    assert_eq!(digits.len(), 32);
                    let id = u128::from_str_radix(&digits, 16).unwrap();
                    assert_ne!(id, 0);
                    assert_eq!(id >> 48, 0);
                    assert_eq!(Host::physical().await.unwrap(), digits);
                })
            }

            /// The NVMe drives of a machine that carries one answer 32 digits
            /// of a nonzero identity, six bits for each of at most 21
            /// characters, the same at a second read, and a machine with no
            /// NVMe controller answers `NotFound`.
            #[test]
            fn drives_of_this_machine() {
                let builder = RuntimeBuilder::try_default().unwrap();
                let runtime = builder.build_local().unwrap();
                runtime.block_on(async {
                    let drives = Host::drives().await;
                    let directory = PathBuf::try_from(NVME).unwrap();
                    let has_controller =
                        match builtins::fs_stream::listdir(&directory).await {
                            Ok(entries) => {
                                let entries: alloc::vec::Vec<_> =
                                    entries.try_collect().await.unwrap();
                                entries.iter().any(|entry| {
                                    matches!(entry.ty(), FileType::Symlink)
                                })
                            }
                            Err(error)
                                if *error.kind() == ErrorKind::NotFound =>
                            {
                                false
                            }
                            Err(error) => panic!("{error}"),
                        };
                    if !has_controller {
                        let error = drives.unwrap_err();
                        assert_eq!(*error.kind(), ErrorKind::NotFound);
                        return;
                    }
                    let digits = drives.unwrap();
                    assert_eq!(digits.len(), 32);
                    let id = u128::from_str_radix(&digits, 16).unwrap();
                    assert_ne!(id, 0);
                    assert_eq!(id >> 126, 0);
                    assert_eq!(Host::drives().await.unwrap(), digits);
                })
            }

            /// An identity of 32 digits keeps its machine, and an empty file,
            /// `uninitialized`, the null identity and the all-ones identity
            /// of a container image name none.
            #[test]
            fn placeholders_of_an_image() {
                let own = "3cfdfe9e59f04c1d8a2b6e7f00112233\n";
                assert!(Host::kept(own));
                let ones = "ffffffffffffffffffffffffffffffff\n\n";
                let null = "00000000000000000000000000000000\n";
                for id in ["", "\n", "uninitialized\n", ones, null] {
                    assert!(!Host::kept(id), "{id:?}");
                }
            }
        }
        _ => {}
    }
}
