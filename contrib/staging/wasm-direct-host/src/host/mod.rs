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
/// UUID on macOS, `MachineGuid` on Windows) and the host name of the machine
/// (`/proc/sys/kernel/hostname` on Linux, the kernel host name on macOS, the
/// DNS host name on Windows).
#[derive(Clone, Debug)]
pub struct Host {
    id: u128,
    name: String,
}

impl Host {
    /// Reads the identity of the machine and its host name once.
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
        use alloc::vec::Vec;

        use wasm_direct_core::{
            builtins::pipe,
            fd::AsRawFd,
            fs::{self, File, FileOptions},
            path::PathBuf,
        };

        use self::consts::{HOSTNAME, LIMIT, MACHINE_ID};

        impl Host {
            /// Answers the 32 hexadecimal digits of the machine identity
            /// through one eDMA read of `/etc/machine-id` and the host name
            /// through one eDMA read of `/proc/sys/kernel/hostname`, whose
            /// statx size of zero leaves the read to its count.
            async fn machine() -> Result<(String, String)> {
                let id = PathBuf::try_new(MACHINE_ID)?;
                let id = fs::read_to_string(&id).await?;
                let options = FileOptions::default().read_only();
                let name = PathBuf::try_new(HOSTNAME)?;
                let file = File::open(&name, options).await?;
                let mut name = Vec::new();
                let offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, offset, &mut name, LIMIT, nonblock);
                let read = read.await;
                file.close().await?;
                read?;
                Ok((id, String::from_utf8(name)?))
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

        use crate::os::windows::RegGetValueA;

        use self::consts::{
            CRYPTOGRAPHY, DASH, GUID, HOSTNAME, LIMIT, MACHINE, STRING, TCPIP,
        };

        impl Host {
            /// Answers the 32 hexadecimal digits of the `MachineGuid` and the
            /// DNS host name of the machine from the registry.
            async fn machine() -> Result<(String, String)> {
                let id = Self::registry(CRYPTOGRAPHY, GUID)?.replace(DASH, "");
                Ok((id, Self::registry(TCPIP, HOSTNAME)?))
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
}
