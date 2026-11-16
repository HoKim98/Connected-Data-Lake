use super::consts;
#[cfg(target_os = "linux")]
use super::linux::{Counters, sample};
use super::native;
use crate::Settings;
use crate::task::LocalJoinHandle;
use alloc::vec::Vec;
#[cfg(not(target_os = "linux"))]
use alloc::{boxed::Box, collections::BTreeMap, string::String};
#[cfg(not(target_os = "linux"))]
use sysinfo::{Disks, Networks, System};
#[cfg(not(target_os = "linux"))]
use wasm_direct_console::telemetry::Network;
use wasm_direct_console::telemetry::{Disk, Sample};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

/// The OS counters travel to the resident probe worker for each reading and
/// come back with its link speeds and volumes.
#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub(crate) struct Counters {
    system: System,
    networks: Networks,
    links: BTreeMap<String, native::Link>,
    disks: Vec<Disk>,
    at: u64,
    last: Sample,
}

/// The sampler task owns the OS counters across every submitted reading.
#[derive(Clone)]
pub struct Sampler {
    commands: TypedTx<Command, RawFd>,
}

enum Command {
    Sample(TypedTx<Result<Sample>>),
    Sampled(Option<Counters>, Result<Sample>),
    Close(TypedTx<bool>),
}

pub(super) fn rate(bytes: u64, elapsed: u64) -> u64 {
    let value = u128::from(bytes) * u128::from(consts::NANOSECONDS)
        / u128::from(elapsed.max(1));
    u64::try_from(value).unwrap_or(u64::MAX)
}

impl Sampler {
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub async fn open(
        settings: Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (commands, work) =
            crate::task::owner(consts::REQUESTS, move |commands| {
                run(settings, commands)
            })
            .await?;
        Ok((Self { commands }, work))
    }

    pub async fn sample(
        &self,
        _settings: &Settings,
        desktop_sessions: u32,
    ) -> Result<Sample> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.commands.send(Command::Sample(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await?,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let mut sample = result?;
        closed?;
        sample.desktop_sessions = desktop_sessions;
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할
        // 수 없다." Drive letters reflect the current OS mount state.
        sample.mount_locations = crate::mount::locations().await?;
        Ok(sample)
    }

    pub async fn close(&self) -> Result<()> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let result = match self.commands.send(Command::Close(reply.tx)).await {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        result?;
        closed
    }
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
// 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// The owner answers its last sample at once. One counter reading at a time
// runs as its own task and returns its counters through this SQ.
async fn run(settings: Settings, commands: TypedPipe2<Command>) -> Result<()> {
    let mut counters = Some(None);
    let mut last = None::<Sample>;
    let mut ended = None::<u64>;
    let mut waiting = Vec::new();
    let mut retiring = crate::task::Retiring::new();
    let result = async {
        loop {
            retiring.reap().await;
            match commands.rx.next().await? {
                Command::Sample(reply) => {
                    match &last {
                        Some(sample) => {
                            retiring.complete(reply, Ok(sample.clone()));
                        }
                        None => waiting.push(reply),
                    }
                    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
                    // A counter reading starts SAMPLE_SECONDS after the last
                    // one ends; requests between them take the last sample.
                    let due = match (&last, ended, native::now()) {
                        (Some(_), Some(at), Some(now)) => {
                            now.saturating_sub(at)
                                >= consts::SAMPLE_SECONDS * consts::NANOSECONDS
                        }
                        _ => true,
                    };
                    if !due {
                        continue;
                    }
                    if let Some(mut reading) = counters.take() {
                        let settings = settings.clone();
                        let completed = commands.tx.detach();
                        retiring.push(async move {
                            let result =
                                sample(&settings, &mut reading, 0).await;
                            let _ = completed
                                .send(Command::Sampled(reading, result))
                                .await;
                            Ok(())
                        });
                    }
                }
                Command::Sampled(reading, result) => {
                    counters = Some(reading);
                    ended = native::now();
                    for reply in waiting.drain(..) {
                        retiring.complete(reply, result.clone());
                    }
                    if let Ok(sample) = result {
                        last = Some(sample);
                    }
                }
                Command::Close(reply) => {
                    retiring.complete(reply, true);
                    return Ok(());
                }
            }
        }
    }
    .await;
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(retired).and(read).and(write)
}

#[cfg(not(target_os = "linux"))]
async fn sample(
    settings: &Settings,
    counters: &mut Option<Counters>,
    desktop_sessions: u32,
) -> Result<Sample> {
    if counters.is_none() {
        let mut system = System::new();
        system.refresh_cpu_usage();
        let networks = Networks::new_with_refreshed_list();
        *counters = Some(Counters {
            system,
            networks,
            links: BTreeMap::new(),
            disks: Vec::new(),
            at: native::now().ok_or(ErrorKind::InvalidData)?,
            last: Sample::default(),
        });
        // CPU and byte rates require two readings. Keep the first interval
        // on the existing eDMA timer while other controller works run.
        crate::time::delay(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL).await?;
    }
    let last = counters.as_ref().ok_or(ErrorKind::InvalidData)?;
    let now = native::now().ok_or(ErrorKind::InvalidData)?;
    if now.saturating_sub(last.at) < consts::NANOSECONDS
        && last.last.sampled_at > 0
    {
        let mut sample = last.last.clone();
        sample.desktop_sessions = desktop_sessions;
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할
        // 수 없다." Drive letters reflect the current OS mount state.
        sample.mount_locations = crate::mount::locations().await?;
        return Ok(sample);
    }
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
    // 식으로 작업 큐를 구성해 처리해야 한다."
    // PDH, IP Helper and volume queries hold their thread until the OS
    // answers. The resident probe worker holds that wait and hands the
    // refreshed counters back through its reply.
    let reading = counters.take().ok_or(ErrorKind::InvalidData)?;
    let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
    let probed = settings
        .tools()
        .probe(crate::tool::Probe::Counters(Box::new(reading), reply.tx))
        .await;
    let answer = match probed {
        Ok(_) => crate::task::receive(&reply.rx).await,
        Err(error) => Err(error),
    };
    let closed = reply.rx.close().await;
    let mut reading = answer?;
    closed?;
    let at = native::now().ok_or(ErrorKind::InvalidData)?;
    let elapsed = at.saturating_sub(reading.at);
    let disks = core::mem::take(&mut reading.disks);
    let mut networks = reading
        .networks
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "lo" | "lo0"))
        .map(|(name, network)| {
            let link = reading.links.get(name).copied().unwrap_or_default();
            Network {
                name: name.clone(),
                received_bytes_per_second: rate(network.received(), elapsed),
                transmitted_bytes_per_second: rate(
                    network.transmitted(),
                    elapsed,
                ),
                received_bytes: network.total_received(),
                transmitted_bytes: network.total_transmitted(),
                capacity_bits_per_second: link.receive.max(link.transmit),
                receive_capacity_bits_per_second: link.receive,
                transmit_capacity_bits_per_second: link.transmit,
            }
        })
        .collect::<Vec<_>>();
    networks.sort_by(|a, b| a.name.cmp(&b.name));
    let sample = Sample {
        sampled_at: builtins::clock::wall_clock_now().await?.as_second(),
        cpu_count: u32::try_from(reading.system.cpus().len())
            .unwrap_or(u32::MAX),
        cpu_percent: reading.system.global_cpu_usage(),
        total_memory_bytes: reading.system.total_memory(),
        available_memory_bytes: reading.system.available_memory(),
        disks,
        networks,
        desktop_sessions,
        mount_locations: crate::mount::locations().await?,
    };
    reading.at = at;
    reading.last = sample.clone();
    *counters = Some(*reading);
    Ok(sample)
}

/// Only the resident probe worker reads the OS counters. PDH, IP Helper and
/// volume queries wait on the OS while the resident runtime keeps serving.
#[cfg(not(target_os = "linux"))]
pub(crate) async fn refresh(mut counters: Box<Counters>) -> Box<Counters> {
    counters.system.refresh_cpu_usage();
    counters.system.refresh_memory();
    counters.networks.refresh(true);
    let names = counters.networks.keys().cloned().collect::<Vec<_>>();
    counters.links = native::links(&names).await;
    counters.disks = disk_snapshot();
    counters
}

/// Only the resident probe worker calls OS volume queries. A FUSE volume may
/// need the resident controller to answer while the OS waits for its counters.
#[cfg(not(target_os = "linux"))]
pub fn disk_snapshot() -> Vec<Disk> {
    Disks::new_with_refreshed_list_specifics(
        sysinfo::DiskRefreshKind::nothing().with_storage(),
    )
    .list()
    .iter()
    .map(|disk| Disk {
        name: disk.name().to_string_lossy().into_owned(),
        native_id: native::volume_id(&disk.mount_point().to_string_lossy()),
        mount_point: disk.mount_point().to_string_lossy().into_owned(),
        filesystem: disk.file_system().to_string_lossy().into_owned(),
        total_bytes: disk.total_space(),
        available_bytes: disk.available_space(),
    })
    .collect()
}

#[cfg(target_os = "linux")]
pub(crate) async fn volumes(
    settings: &Settings,
) -> Result<super::linux::Mounts> {
    observations(settings).await
}

#[cfg(not(windows))]
pub(crate) async fn disks(settings: &Settings) -> Result<Vec<Disk>> {
    cfg_select! {
        target_os = "linux" => {
            Ok(volumes(settings)
                .await?
                .volumes
                .into_iter()
                .map(|volume| volume.disk)
                .collect())
        }
        _ => observations(settings).await,
    }
}

#[cfg(not(windows))]
async fn observations<T: serde::de::DeserializeOwned>(
    settings: &Settings,
) -> Result<T> {
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
    // The resident's eDMA worker owns native disk observations on each OS.
    let result = settings
        .tools()
        .probe(crate::tool::Probe::Disks {
            #[cfg(target_os = "linux")]
            tools: settings.tools(),
        })
        .await?;
    if !result.ok() {
        bail!(
            Other,
            "disk counters could not be read: {}",
            result.reason()
        );
    }
    Ok(serde_json::from_str(&result.stdout)?)
}
