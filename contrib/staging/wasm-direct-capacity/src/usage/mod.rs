//! The use of the cores, the memory and the network of the machine.

mod consts;

use alloc::{string::String, vec::Vec};

use wasm_direct_core::result::Result;

// 교시: "남은일같은소리하네복구다끝냈냐고" and "아무 요청이 없는 상태에서는
// 프로세서 사용량이 0에 가까워야 한다."
/// The use of the machine a program runs on over one short interval: the
/// percent of its cores busy, the bytes of its memory available, and the
/// bytes per second each network interface received and transmitted, each
/// where its platform reads it. A read takes two looks at the counters of the
/// kernel an interval apart and holds no task, timer or poll, so the machine
/// at rest spends zero CPU on it.
#[derive(Clone, Debug, Default)]
pub struct Usage {
    available_memory: Option<u64>,
    cpu_percent: Option<f64>,
    links: Vec<(String, u64)>,
    networks: Vec<(String, u64, u64)>,
}

impl Usage {
    /// Reads immediately available memory while a rate sample is pending.
    pub async fn memory_snapshot() -> Result<Self> {
        cfg_select! {
            target_os = "linux" => {
                let procfs = Mounts::read().await?.procfs()?;
                let memory = Self::kernel(&procfs.join(consts::MEMORY)).await?;
                Ok(Self {
                    available_memory: Self::available(&memory),
                    ..Self::default()
                })
            }
            target_os = "macos" => Ok(Self {
                available_memory: Self::memory(),
                ..Self::default()
            }),
            windows => Ok(Self::snapshot()),
            _ => Ok(Self::default()),
        }
    }

    /// The bytes of the memory the machine holds available.
    pub const fn available_memory(&self) -> Option<u64> {
        self.available_memory
    }

    /// The percent of the cores busy over the interval of the read.
    pub const fn cpu_percent(&self) -> Option<f64> {
        self.cpu_percent
    }

    /// The name of each network interface beside the bytes per second it
    /// received and transmitted over the interval of the read.
    pub fn networks(&self) -> &[(String, u64, u64)] {
        &self.networks
    }

    /// The name of each network interface whose link names its speed beside
    /// that speed in bits per second.
    pub fn links(&self) -> &[(String, u64)] {
        &self.links
    }
}

cfg_select! {
    target_os = "linux" => {
        use wasm_direct_core::{
            builtins::{pipe, time},
            fd::AsRawFd,
            fs::{File, FileOptions},
            path::PathBuf,
        };
        use wasm_direct_host::mounts::Mounts;

        use self::consts::{
            AVAILABLE, FIELDS, FLAGS, IDLE, INTERFACES, INTERVAL, KIB, LIMIT,
            LOOPBACK, MEGABIT, MEMORY, NET, NET_HEADS, PER_SECOND, SPEED_TAIL,
            STAT, STAT_CPU, TRANSMITTED, UNIT, WHOLE,
        };

        impl Usage {
            /// Reads the use over `INTERVAL`: the times of the cores of
            /// `/proc/stat` and the counters of `/proc/net/dev` at its start
            /// and at its end, each through one eDMA read, `MemAvailable` of
            /// `/proc/meminfo` at its end, and the speed of each link of
            /// sysfs, in megabits per second, where its driver names one.
            pub async fn read() -> Result<Self> {
                let mounts = Mounts::read().await?;
                let procfs = mounts.procfs()?;
                let stat_file = procfs.join(STAT);
                let net_file = procfs.join(NET);
                let stat = Self::kernel(&stat_file).await?;
                let net = Self::kernel(&net_file).await?;
                time::sleep(INTERVAL).await?;
                let stat_after = Self::kernel(&stat_file).await?;
                let net_after = Self::kernel(&net_file).await?;
                let memory = Self::kernel(&procfs.join(MEMORY)).await?;
                let interfaces =
                    mounts.sysfs().ok().map(|p| p.join(INTERFACES));
                let mut networks = Vec::new();
                let mut links = Vec::new();
                for sample in Self::traffic(&net, &net_after) {
                    let (name, ..) = &sample;
                    if let Some(interfaces) = &interfaces {
                        let interface = interfaces.join(name);
                        let flags =
                            Self::kernel(&interface.join(FLAGS)).await.ok();
                        let flags = flags.as_deref().and_then(|flags| {
                            u32::from_str_radix(
                                flags.trim().strip_prefix("0x")?,
                                16,
                            )
                            .ok()
                        });
                        if flags.is_some_and(|flags| flags & LOOPBACK != 0) {
                            continue;
                        }
                        let speed = Self::kernel(&interface.join(SPEED_TAIL))
                            .await
                            .ok();
                        let speed =
                            speed.and_then(|speed| speed.trim().parse().ok());
                        if let Some(speed) =
                            speed.filter(|speed: &u64| *speed > 0)
                        {
                            links.push((
                                name.clone(),
                                speed.saturating_mul(MEGABIT),
                            ));
                        }
                    }
                    networks.push(sample);
                }
                Ok(Self {
                    available_memory: Self::available(&memory),
                    cpu_percent: Self::busy(&stat, &stat_after),
                    links,
                    networks,
                })
            }

            /// Reads at most `LIMIT` bytes of the kernel file `path` through
            /// one eDMA read, since its statx size, zero for procfs, leaves
            /// the read to its count.
            async fn kernel(path: &PathBuf) -> Result<String> {
                let options = FileOptions::default().read_only();
                let file = File::open(path, options).await?;
                let mut text = Vec::new();
                let offset = 0;
                let nonblock = false;
                let fd = file.as_raw_fd();
                let read = pipe::pread(fd, offset, &mut text, LIMIT, nonblock);
                let read = read.await;
                file.close().await?;
                read?;
                Ok(String::from_utf8(text)?)
            }

            /// The whole time and the idle time of the cores, the sums of
            /// the first `FIELDS` fields of the line of every core of `stat`
            /// and of its `IDLE` fields.
            fn times(stat: &str) -> Option<(u64, u64)> {
                let line = stat.lines().next()?.strip_prefix(STAT_CPU)?;
                let fields = line.split_whitespace().take(FIELDS);
                let fields: Option<Vec<u64>> =
                    fields.map(|field| field.parse().ok()).collect();
                let fields = fields?;
                let idle = IDLE.iter().filter_map(|at| fields.get(*at)).sum();
                Some((fields.iter().sum(), idle))
            }

            /// The percent of the cores busy between `stat` and `after`.
            fn busy(stat: &str, after: &str) -> Option<f64> {
                let (whole, idle) = Self::times(stat)?;
                let (whole_after, idle_after) = Self::times(after)?;
                let whole = whole_after.checked_sub(whole)?;
                let idle = idle_after.checked_sub(idle)?;
                let busy = whole.checked_sub(idle)?;
                (whole > 0).then(|| busy as f64 * WHOLE / whole as f64)
            }

            /// The received and the transmitted bytes of each interface of
            /// `net`.
            fn counters(net: &str) -> Vec<(String, u64, u64)> {
                let lines = net.lines().skip(NET_HEADS);
                let counter = |line: &str| {
                    let (name, fields) = line.split_once(':')?;
                    let name = name.trim();
                    let mut fields = fields.split_whitespace();
                    let received = fields.next()?.parse().ok()?;
                    let transmitted = fields.nth(TRANSMITTED - 1)?;
                    Some((
                        String::from(name),
                        received,
                        transmitted.parse().ok()?,
                    ))
                };
                lines.filter_map(counter).collect()
            }

            /// The bytes per second each interface received and transmitted
            /// between `net` and `after`.
            fn traffic(net: &str, after: &str) -> Vec<(String, u64, u64)> {
                let before = Self::counters(net);
                let rate =
                    |(name, received, transmitted): (String, u64, u64)| {
                        let (_, received_before, transmitted_before) = before
                            .iter()
                            .find(|(before, ..)| *before == name)?;
                        let received =
                            received.checked_sub(*received_before)?;
                        let transmitted =
                            transmitted.checked_sub(*transmitted_before)?;
                        let received = received.saturating_mul(PER_SECOND);
                        let transmitted =
                            transmitted.saturating_mul(PER_SECOND);
                        Some((name, received, transmitted))
                    };
                Self::counters(after).into_iter().filter_map(rate).collect()
            }

            /// The bytes of `MemAvailable` of `memory`.
            fn available(memory: &str) -> Option<u64> {
                let line = memory
                    .lines()
                    .find_map(|line| line.strip_prefix(AVAILABLE))?;
                let kib = line.trim().strip_suffix(UNIT)?.trim_end();
                kib.parse::<u64>().ok()?.checked_mul(KIB)
            }
        }
    }
    windows => {
        use core::{ptr, slice};

        use wasm_direct_core::builtins::time;

        use crate::os::windows::{
            FreeMibTable, GetIfTable2, GetSystemTimes, GlobalMemoryStatusEx,
        };

        use self::consts::{
            ALIAS, ALIAS_UNITS, AVAILABLE, FLAGS, HARDWARE, IN_OCTETS,
            INTERVAL, OUT_OCTETS, PER_SECOND, RECEIVE_SPEED, ROW, ROWS, STATUS,
            TRANSMIT_SPEED, WHOLE,
        };

        impl Usage {
            /// Reads the memory available before an interval sample exists.
            pub fn snapshot() -> Self {
                Self {
                    available_memory: Self::memory(),
                    ..Self::default()
                }
            }

            /// Reads the use over `INTERVAL`: the times of the cores through
            /// GetSystemTimes and the octets of each hardware interface
            /// through GetIfTable2 at its start and at its end, and the
            /// available memory through GlobalMemoryStatusEx, the call the
            /// capacity takes its memory from.
            pub async fn read() -> Result<Self> {
                let times = Self::times();
                let (octets, _) = Self::octets();
                time::sleep(INTERVAL).await?;
                let times_after = Self::times();
                let (octets_after, links) = Self::octets();
                let networks = octets_after.into_iter().filter_map(
                    |(name, received, transmitted)| {
                        let (_, received_before, transmitted_before) = octets
                            .iter()
                            .find(|(before, ..)| *before == name)?;
                        let received =
                            received.checked_sub(*received_before)?;
                        let transmitted =
                            transmitted.checked_sub(*transmitted_before)?;
                        let received = received.saturating_mul(PER_SECOND);
                        let transmitted =
                            transmitted.saturating_mul(PER_SECOND);
                        Some((name, received, transmitted))
                    },
                );
                let networks = networks.collect();
                let cpu_percent = match (times, times_after) {
                    (Some(times), Some(after)) => Self::busy(times, after),
                    _ => None,
                };
                Ok(Self {
                    available_memory: Self::memory(),
                    cpu_percent,
                    links,
                    networks,
                })
            }

            fn memory() -> Option<u64> {
                let mut status = STATUS;
                // SAFETY: `status` holds the 64 bytes of a `MEMORYSTATUSEX`
                // with its size in its first field.
                let stated = unsafe { GlobalMemoryStatusEx(&mut status) };
                (stated != 0).then(|| status[AVAILABLE])
            }

            /// The alias, the received and the transmitted octets of each
            /// hardware interface of GetIfTable2, a filter or a software
            /// interface left out so no octet counts twice, beside the alias
            /// and the faster of the two link speeds of each.
            fn octets() -> (Vec<(String, u64, u64)>, Vec<(String, u64)>) {
                let mut table = ptr::null_mut();
                // SAFETY: `table` takes the pointer the call allocates.
                if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
                    return (Vec::new(), Vec::new());
                }
                // SAFETY: the table opens with its count in a `u32`.
                let count = unsafe { table.cast::<u32>().read() } as usize;
                let bytes = ROWS.saturating_add(count.saturating_mul(ROW));
                // SAFETY: the table holds its count and `count` rows of
                // `ROW` bytes from `ROWS`, until FreeMibTable below.
                let bytes = unsafe { slice::from_raw_parts(table, bytes) };
                let word = |row: &[u8], at: usize| {
                    let field = row.get(at..at + 8)?;
                    Some(u64::from_le_bytes(field.try_into().ok()?))
                };
                let (mut octets, mut links) = (Vec::new(), Vec::new());
                for row in bytes.get(ROWS..).unwrap_or_default().chunks(ROW) {
                    if row.get(FLAGS).is_none_or(|flags| flags & HARDWARE == 0)
                    {
                        continue;
                    }
                    let alias = row.get(ALIAS..ALIAS + ALIAS_UNITS * 2);
                    let units = alias.unwrap_or_default().chunks(2);
                    let units = units
                        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]));
                    let units: Vec<u16> =
                        units.take_while(|unit| *unit != 0).collect();
                    let name = String::from_utf16_lossy(&units);
                    let speed =
                        word(row, TRANSMIT_SPEED).max(word(row, RECEIVE_SPEED));
                    if let Some(speed) = speed.filter(|speed| *speed > 0) {
                        links.push((name.clone(), speed));
                    }
                    if let (Some(received), Some(transmitted)) =
                        (word(row, IN_OCTETS), word(row, OUT_OCTETS))
                    {
                        octets.push((name, received, transmitted));
                    }
                }
                // SAFETY: `table` names the table GetIfTable2 allocated.
                unsafe { FreeMibTable(table) };
                (octets, links)
            }

            /// The whole time and the idle time of the cores, the kernel time
            /// holding the idle time.
            fn times() -> Option<(u64, u64)> {
                let (mut idle, mut kernel, mut user) = (0, 0, 0);
                // SAFETY: each pointer names a `u64` of this frame, the size
                // and the alignment of a `FILETIME`.
                let read = unsafe {
                    GetSystemTimes(&mut idle, &mut kernel, &mut user)
                };
                (read != 0).then(|| (kernel.saturating_add(user), idle))
            }

            /// The percent of the cores busy between `times` and `after`.
            fn busy(times: (u64, u64), after: (u64, u64)) -> Option<f64> {
                let whole = after.0.checked_sub(times.0)?;
                let idle = after.1.checked_sub(times.1)?;
                let busy = whole.checked_sub(idle)?;
                (whole > 0).then(|| busy as f64 * WHOLE / whole as f64)
            }
        }
    }
    target_os = "macos" => {
        use core::{
            ffi::{CStr, c_char, c_void},
            ptr,
        };

        use wasm_direct_core::builtins::time;

        use crate::os::macos::{
            freeifaddrs, getifaddrs, host_statistics, mach_host_self,
            mach_port_deallocate, mach_task_self_, sysctlbyname,
        };

        use self::consts::{
            ADDRESS, BAUD, DATA, FAMILY, FLAGS, IDLE, IN_BYTES, INTERVAL,
            LEVEL, LINK, LOAD, LOAD_COUNT, LOOPBACK, MEMORY, NAME, NEXT,
            OUT_BYTES, PER_SECOND, PERCENT, WHOLE,
        };

        impl Usage {
            /// Reads the use over `INTERVAL`: the ticks of the cores of
            /// host_statistics and the bytes of each link of getifaddrs at
            /// its start and at its end, and the available memory as the
            /// percent `kern.memorystatus_level` of `hw.memsize` of
            /// sysctlbyname(3).
            pub async fn read() -> Result<Self> {
                // SAFETY: the call takes no pointer.
                let host = unsafe { mach_host_self() };
                let ticks = Self::ticks(host);
                let octets = Self::octets();
                time::sleep(INTERVAL).await?;
                let ticks_after = Self::ticks(host);
                let octets_after = Self::octets();
                let links = octets_after.iter().filter(|(.., baud)| *baud > 0);
                let links = links
                    .map(|(name, .., baud)| (name.clone(), u64::from(*baud)));
                let links = links.collect();
                let networks = octets_after.into_iter().filter_map(
                    |(name, received, transmitted, _): (
                        String,
                        u32,
                        u32,
                        u32,
                    )| {
                        let (_, received_before, transmitted_before, _) =
                            octets
                                .iter()
                                .find(|(before, ..)| *before == name)?;
                        let received = received.wrapping_sub(*received_before);
                        let transmitted =
                            transmitted.wrapping_sub(*transmitted_before);
                        let received = u64::from(received) * PER_SECOND;
                        let transmitted = u64::from(transmitted) * PER_SECOND;
                        Some((name, received, transmitted))
                    },
                );
                let networks = networks.collect();
                // SAFETY: `host` names the send right mach_host_self gave.
                unsafe { mach_port_deallocate(mach_task_self_, host) };
                let cpu_percent = match (ticks, ticks_after) {
                    (Some(ticks), Some(after)) => Self::busy(ticks, after),
                    _ => None,
                };
                Ok(Self {
                    available_memory: Self::memory(),
                    cpu_percent,
                    links,
                    networks,
                })
            }

            fn memory() -> Option<u64> {
                let (mut level, mut memory) = (0_u32, 0_u64);
                let leveled = Self::kernel(LEVEL, &mut level);
                let sized = Self::kernel(MEMORY, &mut memory);
                (leveled == 0 && sized == 0)
                    .then(|| memory / PERCENT * u64::from(level))
            }

            /// The name, the received and the transmitted bytes of each link
            /// of getifaddrs but a loopback, from the 32-bit `ifi_ibytes` and
            /// `ifi_obytes` of its `if_data`, whose wrap the interval takes
            /// through a wrapping difference, beside its `ifi_baudrate` in
            /// bits per second.
            fn octets() -> Vec<(String, u32, u32, u32)> {
                let mut list = ptr::null_mut::<c_void>();
                // SAFETY: `list` takes the pointer the call allocates.
                if unsafe { getifaddrs(&mut list) } != 0 {
                    return Vec::new();
                }
                let mut octets = Vec::new();
                let mut at = list.cast::<u8>();
                while !at.is_null() {
                    // SAFETY: `at` names one `ifaddrs` of the list, read by
                    // the offsets of its fields, until freeifaddrs below.
                    let entry = unsafe {
                        let field =
                            |offset| at.add(offset).cast::<*mut u8>().read();
                        let flags = at.add(FLAGS).cast::<u32>().read();
                        let address = field(ADDRESS);
                        let data = field(DATA);
                        let family = (!address.is_null())
                            .then(|| address.add(FAMILY).read());
                        let link =
                            family == Some(LINK) && flags & LOOPBACK == 0;
                        let entry = (link && !data.is_null()).then(|| {
                            let name =
                                CStr::from_ptr(field(NAME).cast::<c_char>());
                            let received = data
                                .add(IN_BYTES)
                                .cast::<u32>()
                                .read_unaligned();
                            let transmitted = data
                                .add(OUT_BYTES)
                                .cast::<u32>()
                                .read_unaligned();
                            let baud =
                                data.add(BAUD).cast::<u32>().read_unaligned();
                            (
                                String::from(name.to_string_lossy()),
                                received,
                                transmitted,
                                baud,
                            )
                        });
                        at = field(NEXT);
                        entry
                    };
                    octets.extend(entry);
                }
                // SAFETY: `list` names the list getifaddrs allocated.
                unsafe { freeifaddrs(list) };
                octets
            }

            /// The whole ticks and the idle ticks of the cores, the user,
            /// system, idle and nice ticks of `HOST_CPU_LOAD_INFO`.
            fn ticks(host: u32) -> Option<(u64, u64)> {
                let mut ticks = [0_u32; LOAD_COUNT];
                let mut count = LOAD_COUNT as u32;
                // SAFETY: `ticks` holds `count` integers.
                let read = unsafe {
                    host_statistics(host, LOAD, ticks.as_mut_ptr(), &mut count)
                };
                let whole = ticks.iter().map(|tick| u64::from(*tick)).sum();
                (read == 0).then(|| (whole, u64::from(ticks[IDLE])))
            }

            /// The percent of the cores busy between `ticks` and `after`.
            fn busy(ticks: (u64, u64), after: (u64, u64)) -> Option<f64> {
                let whole = after.0.checked_sub(ticks.0)?;
                let idle = after.1.checked_sub(ticks.1)?;
                let busy = whole.checked_sub(idle)?;
                (whole > 0).then(|| busy as f64 * WHOLE / whole as f64)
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
    _ => {
        impl Usage {
            /// Reads no use on a platform whose counters stand outside the
            /// reads of this crate.
            pub async fn read() -> Result<Self> {
                Ok(Self::default())
            }
        }
    }
}
