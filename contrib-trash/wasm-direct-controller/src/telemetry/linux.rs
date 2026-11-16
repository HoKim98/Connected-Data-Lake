//! Linux observations are read by their owner through eDMA file and process
//! works.
pub(crate) mod blocks;
mod consts;

use super::{native, sampler};
use crate::{Settings, platform::credentials, tool::Tools};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{net::Ipv6Addr, time::Duration};
use polylogy_probe::sysfs;
use serde::{Deserialize, Serialize};
use wasm_direct_console::telemetry::{Disk, Network, Sample};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
    result::Result,
};

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고,
// 예외는 없다."
pub(crate) struct System {
    pub cpu_count: u32,
    pub total_memory: u64,
    pub available_memory: u64,
    ticks: u64,
    idle: u64,
}

impl System {
    pub(crate) async fn read() -> Result<Self> {
        let cpu = sysfs::read_text(consts::CPU).await?;
        let mut fields = cpu
            .lines()
            .next()
            .ok_or(ErrorKind::InvalidData)?
            .split_whitespace();
        if fields.next() != Some("cpu") {
            return Err(ErrorKind::InvalidData.into());
        }
        let values = fields
            .take(consts::CPU_FIELDS)
            .map(|value| {
                value
                    .parse::<u64>()
                    .map_err(|_| ErrorKind::InvalidData.into())
            })
            .collect::<Result<Vec<_>>>()?;
        let idle = values
            .get(3)
            .ok_or(ErrorKind::InvalidData)?
            .saturating_add(*values.get(4).ok_or(ErrorKind::InvalidData)?);
        let memory = sysfs::read_text(consts::MEMORY).await?;
        let memory = memory
            .lines()
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                let value =
                    value.split_whitespace().next()?.parse::<u64>().ok()?;
                Some((name, value.saturating_mul(consts::KIBIBYTE)))
            })
            .collect::<BTreeMap<_, _>>();
        Ok(Self {
            cpu_count: u32::try_from(
                cpu.lines()
                    .filter(|line| {
                        line.strip_prefix("cpu").is_some_and(|line| {
                            line.as_bytes()
                                .first()
                                .is_some_and(u8::is_ascii_digit)
                        })
                    })
                    .count(),
            )
            .map_err(|_| ErrorKind::InvalidData)?,
            total_memory: *memory
                .get("MemTotal")
                .ok_or(ErrorKind::InvalidData)?,
            available_memory: *memory
                .get("MemAvailable")
                .ok_or(ErrorKind::InvalidData)?,
            ticks: values.iter().copied().sum(),
            idle,
        })
    }
}

pub(crate) async fn kernel() -> Result<String> {
    sysfs::read_text(consts::KERNEL).await
}

#[derive(Clone, Default)]
pub(crate) struct Interface {
    pub name: String,
    pub mac: String,
    pub addresses: Vec<String>,
    pub received: u64,
    pub transmitted: u64,
}

async fn traffic() -> Result<BTreeMap<String, (u64, u64)>> {
    let source = sysfs::read_text(consts::NETWORK).await?;
    source
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(name, fields)| {
            let mut fields = fields.split_whitespace();
            let received = fields
                .next()
                .ok_or(ErrorKind::InvalidData)?
                .parse()
                .map_err(|_| ErrorKind::InvalidData)?;
            let transmitted = fields
                .nth(7)
                .ok_or(ErrorKind::InvalidData)?
                .parse()
                .map_err(|_| ErrorKind::InvalidData)?;
            Ok((name.trim().to_string(), (received, transmitted)))
        })
        .collect()
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로"
pub(crate) async fn interfaces(
    observed: &polylogy_probe::net::Network,
) -> Result<Vec<Interface>> {
    // 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
    // gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지
    // 않는다." Kernel attributes and address tables are read through core
    // eDMA.
    let mut traffic = traffic().await?;
    let mut interfaces = observed
        .interfaces
        .iter()
        .map(|row| {
            let name = row.name.clone();
            let mac = row
                .address
                .clone()
                .unwrap_or_else(|| consts::EMPTY_MAC.to_string());
            let addresses = row
                .ipv4
                .iter()
                .map(|(address, prefix)| format!("{address}/{prefix}"))
                .collect();
            let (received, transmitted) =
                traffic.remove(&name).unwrap_or_default();
            Interface {
                name,
                mac,
                addresses,
                received,
                transmitted,
            }
        })
        .collect::<Vec<_>>();
    if let Some(source) = sysfs::proc_text(consts::IPV6_INTERFACES).await {
        for line in source.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() != consts::IPV6_FIELDS
                || fields[0].len() != consts::IPV6_ADDRESS_HEX
            {
                return Err(ErrorKind::InvalidData.into());
            }
            let address = u128::from_str_radix(fields[0], 16)
                .map(Ipv6Addr::from)
                .map_err(|_| ErrorKind::InvalidData)?;
            let prefix = u8::from_str_radix(fields[2], 16)
                .map_err(|_| ErrorKind::InvalidData)?;
            if let Some(interface) = interfaces
                .iter_mut()
                .find(|interface| interface.name == fields[5])
            {
                interface.addresses.push(format!("{address}/{prefix}"));
            }
        }
    }
    // Keep the existing kernel resource names when an entry has no IP address.
    for name in sysfs::names(consts::INTERFACES).await {
        if interfaces.iter().any(|interface| interface.name == name) {
            continue;
        }
        let mac =
            sysfs::text(&format!("{}/{name}/address", consts::INTERFACES))
                .await
                .unwrap_or_else(|| consts::EMPTY_MAC.to_string());
        let (received, transmitted) = traffic.remove(&name).unwrap_or_default();
        interfaces.push(Interface {
            name,
            mac,
            received,
            transmitted,
            ..Interface::default()
        });
    }
    Ok(interfaces)
}

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// The kept interface reading takes fresh traffic counters on each rescan.
pub(crate) async fn counted(kept: &[Interface]) -> Result<Vec<Interface>> {
    let mut traffic = traffic().await?;
    Ok(kept
        .iter()
        .map(|interface| {
            let (received, transmitted) =
                traffic.remove(&interface.name).unwrap_or_default();
            Interface {
                received,
                transmitted,
                ..interface.clone()
            }
        })
        .collect())
}

pub(super) struct Counters {
    system: System,
    networks: BTreeMap<String, (u64, u64)>,
    at: u64,
    last: Sample,
}

// 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기"
pub(super) async fn sample(
    settings: &Settings,
    counters: &mut Option<Counters>,
    desktop_sessions: u32,
) -> Result<Sample> {
    if counters.is_none() {
        *counters = Some(Counters {
            system: System::read().await?,
            networks: traffic().await?,
            at: native::now().ok_or(ErrorKind::InvalidData)?,
            last: Sample::default(),
        });
        crate::time::delay(Duration::from_millis(
            consts::INITIAL_SAMPLE_MILLISECONDS,
        ))
        .await?;
    }
    let counters = counters.as_mut().ok_or(ErrorKind::InvalidData)?;
    let at = native::now().ok_or(ErrorKind::InvalidData)?;
    if at.saturating_sub(counters.at) < super::consts::NANOSECONDS
        && counters.last.sampled_at > 0
    {
        let mut sample = counters.last.clone();
        sample.desktop_sessions = desktop_sessions;
        sample.mount_locations = crate::mount::locations().await?;
        return Ok(sample);
    }
    let system = System::read().await?;
    let networks = traffic().await?;
    let elapsed = at.saturating_sub(counters.at);
    let names = networks.keys().cloned().collect::<Vec<_>>();
    let links = native::links(&names).await;
    let mut readings = Vec::new();
    for (name, &(received, transmitted)) in &networks {
        if name == "lo" {
            continue;
        }
        let (old_received, old_transmitted) = counters
            .networks
            .get(name)
            .copied()
            .unwrap_or((received, transmitted));
        let link = links.get(name).copied().unwrap_or_default();
        readings.push(Network {
            name: name.clone(),
            received_bytes_per_second: sampler::rate(
                received.saturating_sub(old_received),
                elapsed,
            ),
            transmitted_bytes_per_second: sampler::rate(
                transmitted.saturating_sub(old_transmitted),
                elapsed,
            ),
            received_bytes: received,
            transmitted_bytes: transmitted,
            capacity_bits_per_second: link.receive.max(link.transmit),
            receive_capacity_bits_per_second: link.receive,
            transmit_capacity_bits_per_second: link.transmit,
        });
    }
    let ticks = system.ticks.saturating_sub(counters.system.ticks);
    let idle = system.idle.saturating_sub(counters.system.idle);
    let sample = Sample {
        sampled_at: builtins::clock::wall_clock_now().await?.as_second(),
        cpu_count: system.cpu_count,
        cpu_percent: ticks.saturating_sub(idle) as f32 * 100.0
            / ticks.max(1) as f32,
        total_memory_bytes: system.total_memory,
        available_memory_bytes: system.available_memory,
        disks: sampler::disks(settings).await?,
        networks: readings,
        desktop_sessions,
        mount_locations: crate::mount::locations().await?,
    };
    counters.system = system;
    counters.networks = networks;
    counters.at = at;
    counters.last = sample.clone();
    Ok(sample)
}

fn unescape(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로"
#[derive(Deserialize, Serialize)]
pub(crate) struct Volume {
    pub disk: Disk,
    pub directory: bool,
}

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// One mount table reading serves the volumes and the mount points of every
// block device.
#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Mounts {
    pub volumes: Vec<Volume>,
    pub devices: BTreeMap<String, Vec<String>>,
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고"
pub(crate) async fn disks(_tools: &Tools) -> Result<Mounts> {
    let source = sysfs::read_text(consts::MOUNT_INFO).await?;
    let mut mounts = Mounts::default();
    for line in source.lines() {
        let (mount, source) = line
            .split_once(consts::MOUNT_INFO_SEPARATOR)
            .ok_or(ErrorKind::InvalidData)?;
        let mut fields = mount.split_whitespace();
        let device = fields.nth(2).ok_or(ErrorKind::InvalidData)?;
        let mount_point =
            unescape(fields.nth(1).ok_or(ErrorKind::InvalidData)?);
        let mount_options = fields.next().ok_or(ErrorKind::InvalidData)?;
        mounts
            .devices
            .entry(device.to_string())
            .or_default()
            .push(mount_point.clone());
        let mut fields = source.split_whitespace();
        let filesystem =
            fields.next().ok_or(ErrorKind::InvalidData)?.to_string();
        let name = unescape(fields.next().ok_or(ErrorKind::InvalidData)?);
        if consts::PSEUDO_FILESYSTEMS.contains(&filesystem.as_str())
            || mount_point.starts_with("/sys")
            || mount_point.starts_with("/proc")
            || (mount_point.starts_with("/run")
                && !mount_point.starts_with("/run/media"))
            || name.starts_with("sunrpc")
        {
            continue;
        }
        let options = format!(
            "{mount_options},{}",
            fields.next().ok_or(ErrorKind::InvalidData)?
        );
        let disk = Disk {
            name,
            mount_point,
            filesystem,
            ..Disk::default()
        };
        let credentials =
            credentials::Credentials::enter(&disk.filesystem, &options)?;
        let observed = volume(disk).await;
        let restored =
            credentials.map(credentials::Credentials::close).transpose();
        let observed = observed?;
        restored?;
        mounts.volumes.push(observed);
    }
    Ok(mounts)
}

async fn volume(mut disk: Disk) -> Result<Volume> {
    let file = File::open(
        &PathBuf::try_from(disk.mount_point.as_str())?,
        FileOptions::default().read_only(),
    )
    .await?;
    let directory = file.metadata.is_dir();
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // The resident's existing native-volume owner queries the Linux VFS
    // ABI on its eDMA-opened descriptor, including controller FUSE mounts.
    let mut stat = core::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor stays open and statfs initializes the output.
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    let result = if result == 0 {
        // SAFETY: the successful native query initialized every field.
        Ok(unsafe { stat.assume_init() })
    } else {
        Err(Error::last_os_error())
    };
    let closed = file.fd.close().await;
    let stat = result?;
    closed?;
    let block_size = u64::try_from(if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    })
    .map_err(|_| ErrorKind::InvalidData)?;
    disk.total_bytes = stat.f_blocks.saturating_mul(block_size);
    disk.available_bytes = stat.f_bavail.saturating_mul(block_size);
    let mut native_id = [0; core::mem::size_of::<libc::fsid_t>()];
    // SAFETY: fsid_t is an initialized opaque kernel identifier.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!(stat.f_fsid).cast::<u8>(),
            native_id.as_mut_ptr(),
            native_id.len(),
        );
    }
    disk.native_id = format!("fsid:{}", wasm_direct_fs::hex(&native_id));
    Ok(Volume { disk, directory })
}
