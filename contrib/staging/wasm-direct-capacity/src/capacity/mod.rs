//! The logical cores and the memory of the machine.

mod consts;

use wasm_direct_core::result::Result;

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고" and "인지가능한 모든 리소스를 등록해야
// 하므로, 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
// 사용자가 직접 하는 경우가 없어야 한다."
/// The capacity of the machine a program runs on: its logical cores (the
/// online CPUs of sysfs on Linux, `hw.logicalcpu` on macOS, the active
/// processors of every group on Windows) and the bytes of its physical memory
/// (`MemTotal` of procfs on Linux, `hw.memsize` on macOS, `ullTotalPhys` on
/// Windows).
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    cores: u32,
    memory: u64,
}

impl Capacity {
    /// Reads the logical cores and the memory of the machine.
    pub async fn read() -> Result<Self> {
        let (cores, memory) = Self::machine().await?;
        Ok(Self { cores, memory })
    }

    /// The logical cores of the machine.
    pub const fn cores(&self) -> u32 {
        self.cores
    }

    /// The bytes of the physical memory of the machine.
    pub const fn memory(&self) -> u64 {
        self.memory
    }
}

cfg_select! {
    target_os = "linux" => {
        use alloc::{string::String, vec::Vec};
        use core::{fmt::Display, str::FromStr};
        use wasm_direct_host::mounts::Mounts;

        use wasm_direct_core::{
            builtins::pipe,
            error::Error,
            fd::AsRawFd,
            fs::{File, FileOptions},
            path::PathBuf,
        };

        use self::consts::{
            CORES, CORES_LIMIT, KIB, LINE, LIST, MEMORY, MEMORY_LIMIT, RANGE,
            TOTAL, UNIT,
        };

        impl Capacity {
            /// Answers the logical cores through one eDMA read of the online
            /// CPU list of sysfs and the memory through one eDMA read of the
            /// first line of `/proc/meminfo`.
            async fn machine() -> Result<(u32, u64)> {
                let mounts = Mounts::read().await?;
                let cores =
                    Self::kernel(&mounts.sysfs()?.join(CORES), CORES_LIMIT)
                        .await?;
                let memory =
                    Self::kernel(&mounts.procfs()?.join(MEMORY), MEMORY_LIMIT)
                        .await?;
                Ok((Self::cores_of(&cores)?, Self::memory_of(&memory)?))
            }

            /// Reads at most `limit` bytes of the kernel file `path` through
            /// one eDMA read, since its statx size, zero for procfs and one
            /// page for sysfs, leaves the read to its count.
            async fn kernel(path: &PathBuf, limit: u64) -> Result<String> {
                let options = FileOptions::default().read_only();
                let file = File::open(path, options).await?;
                let mut text = Vec::new();
                let offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, offset, &mut text, limit, nonblock);
                let read = read.await;
                file.close().await?;
                read?;
                Ok(String::from_utf8(text)?)
            }

            /// Counts the CPUs of the list `online`, ranges such as
            /// `0-11,24-35` with a line end.
            fn cores_of(online: &str) -> Result<u32> {
                let mut cores = 0_u32;
                for range in online.trim_end().split(LIST) {
                    let (first, last) =
                        range.split_once(RANGE).unwrap_or((range, range));
                    let first = Self::number::<u32>(first)?;
                    let span = Self::number::<u32>(last)?.checked_sub(first);
                    let span = span.and_then(|span| span.checked_add(1));
                    let sum = span.and_then(|span| cores.checked_add(span));
                    cores = sum.ok_or_else(|| {
                        Error::InvalidData(format_args!("CPU range {range:?}"))
                    })?;
                }
                Ok(cores)
            }

            /// Answers the bytes of `MemTotal`, the first line of `info`, such
            /// as `MemTotal:       57255380 kB` with a line end.
            fn memory_of(info: &str) -> Result<u64> {
                let (line, _) = info.split_once(LINE).unwrap_or((info, ""));
                let kib = line.strip_prefix(TOTAL);
                let Some(kib) = kib.and_then(|kib| kib.strip_suffix(UNIT))
                else {
                    return Err(Error::InvalidData(format_args!("{line:?}")));
                };
                let memory = Self::number::<u64>(kib.trim_start())?;
                let memory = memory.checked_mul(KIB);
                memory
                    .ok_or_else(|| Error::InvalidData(format_args!("{line:?}")))
            }

            /// Parses the decimal digits `digits`.
            fn number<N>(digits: &str) -> Result<N>
            where
                N: FromStr<Err: Display>,
            {
                digits.parse().map_err(|error| {
                    Error::InvalidData(format_args!("{error}: {digits:?}"))
                })
            }
        }
    }
    target_os = "macos" => {
        use core::{ffi::CStr, ptr};

        use wasm_direct_core::error::bail;

        use crate::os::macos::sysctlbyname;

        use self::consts::{CORES, MEMORY};

        impl Capacity {
            /// Answers the logical cores through `hw.logicalcpu` and the
            /// physical memory through `hw.memsize` of sysctlbyname(3).
            async fn machine() -> Result<(u32, u64)> {
                let (mut cores, mut memory) = (0_u32, 0_u64);
                let cored = Self::kernel(CORES, &mut cores);
                let sized = Self::kernel(MEMORY, &mut memory);
                if cored != 0 || sized != 0 {
                    bail!(NotFound, "logical cores {cored}, memory {sized}");
                }
                Ok((cores, memory))
            }

            /// Reads the kernel state `name` into `value` and answers the
            /// status of sysctlbyname(3).
            fn kernel<T>(name: &CStr, value: &mut T) -> i32 {
                let mut size = size_of::<T>();
                let (new, new_size) = (ptr::null(), 0);
                let old = ptr::from_mut(value).cast();
                // SAFETY: `name` ends in NUL, `value` holds `size` bytes and
                // the null `new` sets nothing.
                unsafe {
                    sysctlbyname(name.as_ptr(), old, &mut size, new, new_size)
                }
            }
        }
    }
    windows => {
        use wasm_direct_core::error::bail;

        use crate::os::windows::{
            GetActiveProcessorCount, GlobalMemoryStatusEx,
        };

        use self::consts::{GROUPS, STATUS, TOTAL};

        impl Capacity {
            /// Answers the logical cores of every processor group through
            /// GetActiveProcessorCount and the physical memory through
            /// GlobalMemoryStatusEx.
            async fn machine() -> Result<(u32, u64)> {
                let mut status = STATUS;
                // SAFETY: the call takes no pointer.
                let cores = unsafe { GetActiveProcessorCount(GROUPS) };
                // SAFETY: `status` holds the 64 bytes of a `MEMORYSTATUSEX`
                // with its size in its first field.
                let stated = unsafe { GlobalMemoryStatusEx(&mut status) };
                if cores == 0 || stated == 0 {
                    bail!(
                        NotFound,
                        "logical cores {cores}, memory status {stated}"
                    );
                }
                Ok((cores, status[TOTAL]))
            }
        }
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{RuntimeBuilder, default::TryDefault};

    use super::Capacity;

    /// On every platform the machine holds at least one logical core and
    /// some memory, and a second read answers the same capacity.
    #[test]
    fn capacity_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let capacity = Capacity::read().await.unwrap();
            assert_ne!(capacity.cores(), 0);
            assert_ne!(capacity.memory(), 0);
            let again = Capacity::read().await.unwrap();
            let read = (again.cores(), again.memory());
            assert_eq!(read, (capacity.cores(), capacity.memory()));
        })
    }

    cfg_select! {
        target_os = "linux" => {
            /// The CPU list counts single CPUs and ranges with or without a
            /// line end, and every list out of form, empty, reversed, out of
            /// digits or past `u32`, answers `InvalidData`; the first line of
            /// `/proc/meminfo` answers its kibibytes in bytes with or without
            /// the lines after it, and a first line of another name, without
            /// its unit or its number, or past `u64` in bytes answers
            /// `InvalidData`.
            #[test]
            fn kernel_forms() {
                let forms = ["0", "0-47\n", "0-11,24-35\n", "0,2-3\n"];
                let cores = forms.map(Capacity::cores_of);
                assert_eq!(cores.map(Result::unwrap), [1, 48, 24, 3]);
                for online in
                    ["", "\n", "3-1", "a", "0-1,", "-1", "0-4294967295"]
                {
                    assert!(Capacity::cores_of(online).is_err());
                }
                let info = "MemTotal:       57255380 kB\nMemFree:  ";
                let memory = Capacity::memory_of(info).unwrap();
                assert_eq!(memory, 57_255_380 * 1_024);
                let info = "MemTotal: 1 kB";
                assert_eq!(Capacity::memory_of(info).unwrap(), 1_024);
                for info in [
                    "",
                    "MemFree:        1 kB\n",
                    "MemTotal:       1\n",
                    "MemTotal: kB\n",
                    "MemTotal:       18014398509481984 kB\n",
                ] {
                    assert!(Capacity::memory_of(info).is_err());
                }
            }
        }
        _ => {}
    }
}
