//! The qemu VM a VFIO lease runs.
//!
//! Each leased function takes a root port of its own that reserves the
//! 64-bit prefetchable window of its BARs; with `switches`, every host
//! switch that carries leased functions becomes one emulated switch (a root
//! port, an upstream port and one downstream port per function). SeaBIOS
//! lays two functions with 64 GiB BARs under one emulated switch with the
//! largest BAR outside its downstream window, so `switches` serves firmware
//! that sizes bridge windows to their largest BAR alignment. Guest memory
//! binds to the host NUMA node of the functions where that node's free and
//! reclaimable memory holds all of it, and prefers that node with the rest
//! on the other online nodes otherwise ([`Memory`]); the vCPUs run in a
//! cgroup whose cpuset is that node, and the SMBIOS system uuid equals the
//! lease id, so the graph probed inside the VM joins the host lease.

use alloc::{format, string::String, vec::Vec};
use core::time::Duration;

use serde::{Deserialize, Serialize};
use wasm_direct_core::builtins;

use crate::{
    attr,
    cgroup::{self, Group},
    config::Config,
    consts::vm::{CACHE_FIELD, FIELD_UNIT, FREE_FIELD, KIB_PER_MIB},
    fault::{Result, bail},
    process,
};

/// The machine shape of a VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VmSpec {
    /// The qemu tool name or path. An omitted value resolves the system
    /// emulator for the host architecture using the configured tool paths.
    pub qemu: String,
    /// The `-machine` value. An omitted value selects a PCIe machine for
    /// the host architecture.
    pub machine: String,
    /// The `-cpu` value.
    pub cpu: String,
    /// vCPU count; zero takes every CPU of the NUMA node.
    pub vcpus: u32,
    /// Guest memory in MiB.
    pub memory_mib: u64,
    /// Host NUMA node; absent takes the node the functions share.
    pub numa: Option<u32>,
    /// Adds an emulated IOMMU.
    pub iommu: bool,
    /// Mirrors each host switch as one emulated switch.
    pub switches: bool,
    pub kernel: Option<String>,
    pub initrd: Option<String>,
    pub append: Option<String>,
    /// `-drive` values.
    pub drives: Vec<String>,
    /// `-netdev` values.
    pub netdevs: Vec<String>,
    /// Additional `-device` values.
    pub devices: Vec<String>,
    /// How to reach the VM, kept in the lease.
    pub ssh: Option<String>,
    /// Arguments appended verbatim.
    pub extra: Vec<String>,
}

impl Default for VmSpec {
    fn default() -> Self {
        Self {
            qemu: String::new(),
            machine: String::new(),
            cpu: String::from("host"),
            vcpus: 0,
            memory_mib: 8192,
            numa: None,
            iommu: false,
            switches: false,
            kernel: None,
            initrd: None,
            append: None,
            drives: Vec::new(),
            netdevs: Vec::new(),
            devices: Vec::new(),
            ssh: None,
            extra: Vec::new(),
        }
    }
}

/// One leased function and the host switch above it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Passthrough {
    pub function: String,
    /// The upstream port of the host switch, absent for a function on a
    /// root port.
    pub switch: Option<String>,
    pub numa: Option<u32>,
    /// Bytes of the function's 64-bit prefetchable BARs.
    #[serde(default)]
    pub prefetch64_bytes: u64,
}

/// The files of one VM under `<state>/vm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VmFiles {
    pub pidfile: String,
    pub qmp: String,
    pub serial: String,
}

impl VmFiles {
    pub fn of(config: &Config, id: &str) -> Self {
        let dir = config.state_path("vm");
        Self {
            pidfile: format!("{dir}/{id}.pid"),
            qmp: format!("{dir}/{id}.qmp"),
            serial: format!("{dir}/{id}.log"),
        }
    }
}

/// A running VM.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Running {
    pub id: String,
    pub pid: u32,
    pub numa: Option<u32>,
    pub vcpus: u32,
    pub group: Group,
    pub files: VmFiles,
    pub argv: Vec<String>,
    pub ssh: Option<String>,
}

/// The 64-bit prefetchable window a root port reserves for its members:
/// their BAR bytes rounded up to a power of two, `None` when they carry
/// none.
pub fn prefetch64_window(members: &[&Passthrough]) -> Option<u64> {
    let bytes = members
        .iter()
        .map(|member| member.prefetch64_bytes)
        .fold(0u64, u64::saturating_add);
    (bytes > 0).then(|| bytes.checked_next_power_of_two().unwrap_or(bytes))
}

/// The emulated PCIe tree as `-device` values: one root port per function,
/// or with `switches` one emulated switch per host switch. Each root port
/// reserves the 64-bit prefetchable window its members' BARs take.
pub fn topology(functions: &[Passthrough], switches: bool) -> Vec<String> {
    let mut groups: Vec<(Option<&str>, Vec<&Passthrough>)> = Vec::new();
    for function in functions {
        let switch = function.switch.as_deref().filter(|_| switches);
        match groups
            .iter_mut()
            .find(|(key, _)| key.is_some() && *key == switch)
        {
            Some((_, members)) => members.push(function),
            None => groups.push((switch, alloc::vec![function])),
        }
    }
    let mut devices = Vec::new();
    let mut chassis = 0u32;
    for (index, (switch, members)) in groups.iter().enumerate() {
        chassis += 1;
        let root = format!("rp{index}");
        let reserve = prefetch64_window(members)
            .map_or_else(String::new, |bytes| {
                format!(",pref64-reserve={bytes}")
            });
        devices.push(format!(
            "pcie-root-port,id={root},bus=pcie.0,chassis={chassis},slot=0{reserve}"
        ));
        let members: Vec<&str> = members
            .iter()
            .map(|member| member.function.as_str())
            .collect();
        match switch {
            Some(_) => {
                let upstream = format!("up{index}");
                devices
                    .push(format!("x3130-upstream,id={upstream},bus={root}"));
                for (slot, function) in members.iter().enumerate() {
                    chassis += 1;
                    let downstream = format!("dn{index}s{slot}");
                    devices.push(format!(
                        "xio3130-downstream,id={downstream},bus={upstream},chassis={chassis},slot={slot}"
                    ));
                    devices.push(format!(
                        "vfio-pci,host={function},bus={downstream}"
                    ));
                }
            }
            None => {
                for function in members {
                    devices
                        .push(format!("vfio-pci,host={function},bus={root}"));
                }
            }
        }
    }
    devices
}

/// The NUMA node every function shares.
pub fn shared_numa(functions: &[Passthrough]) -> Option<u32> {
    let first = functions.first()?.numa?;
    functions
        .iter()
        .all(|function| function.numa == Some(first))
        .then_some(first)
}

/// Where the guest memory of a VM lives on the host.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Memory {
    /// Any host node.
    Anywhere,
    /// The node alone: its free and reclaimable memory holds all of it.
    Bind(u32),
    /// The node first, the other online nodes for the rest.
    Prefer(u32),
}

impl Memory {
    /// The `cpuset.mems` of the VM's cgroup: the bound node, or every
    /// online node for a preferred one.
    async fn mems(self, config: &Config) -> Result<Option<String>> {
        Ok(match self {
            Self::Anywhere => None,
            Self::Bind(node) => Some(format!("{node}")),
            Self::Prefer(_) => Some(
                attr::text(&format!(
                    "{}/devices/system/node/online",
                    config.sysfs
                ))
                .await?,
            ),
        })
    }
}

/// The guest memory placement of a VM of `spec` on node `numa`: bound where
/// the node's free memory and page cache hold `spec.memory_mib`, preferred
/// otherwise.
pub async fn memory(
    config: &Config,
    numa: Option<u32>,
    spec: &VmSpec,
) -> Result<Memory> {
    let Some(node) = numa else {
        return Ok(Memory::Anywhere);
    };
    let info = attr::text(&format!(
        "{}/devices/system/node/node{node}/meminfo",
        config.sysfs
    ))
    .await?;
    let kib = |field: &str| {
        info.lines()
            .find_map(|line| {
                let (_, value) = line.split_once(field)?;
                value
                    .trim()
                    .strip_suffix(FIELD_UNIT)?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .unwrap_or(0)
    };
    let held = kib(FREE_FIELD).saturating_add(kib(CACHE_FIELD)) / KIB_PER_MIB;
    Ok(if held >= spec.memory_mib {
        Memory::Bind(node)
    } else {
        Memory::Prefer(node)
    })
}

/// The qemu command line below the program path.
pub fn arguments(
    id: &str,
    spec: &VmSpec,
    functions: &[Passthrough],
    memory: Memory,
    vcpus: u32,
    files: &VmFiles,
) -> Vec<String> {
    let mut machine = spec.machine.clone();
    let model = machine.split(',').next().unwrap_or_default();
    let virt = model == "virt" || model.starts_with("virt-");
    if spec.iommu
        && virt
        && !machine.split(',').any(|part| part.starts_with("iommu="))
    {
        machine.push_str(",iommu=smmuv3");
    }
    let mut argv: Vec<String> = Vec::new();
    let mut push = |flag: &str, value: String| {
        argv.push(String::from(flag));
        argv.push(value);
    };
    push("-name", format!("polylogy-{id}"));
    push("-uuid", String::from(id));
    push(
        "-smbios",
        format!("type=1,uuid={id},serial=polylogy-{id},product=polylogy-vm"),
    );
    if !machine.is_empty() {
        push("-machine", machine);
    }
    push("-cpu", spec.cpu.clone());
    push("-smp", format!("{vcpus}"));
    push("-m", format!("{}M", spec.memory_mib));
    let policy = match memory {
        Memory::Anywhere => String::new(),
        Memory::Bind(node) => format!(",host-nodes={node},policy=bind"),
        Memory::Prefer(node) => {
            format!(",host-nodes={node},policy=preferred")
        }
    };
    push(
        "-object",
        format!(
            "memory-backend-ram,id=mem0,size={}M{policy}",
            spec.memory_mib
        ),
    );
    let last = vcpus.saturating_sub(1);
    push("-numa", format!("node,nodeid=0,cpus=0-{last},memdev=mem0"));
    if spec.iommu && !virt {
        push(
            "-device",
            String::from("intel-iommu,intremap=on,caching-mode=on"),
        );
    }
    for device in topology(functions, spec.switches) {
        push("-device", device);
    }
    for device in &spec.devices {
        push("-device", device.clone());
    }
    for drive in &spec.drives {
        push("-drive", drive.clone());
    }
    for netdev in &spec.netdevs {
        push("-netdev", netdev.clone());
    }
    if let Some(kernel) = &spec.kernel {
        push("-kernel", kernel.clone());
    }
    if let Some(initrd) = &spec.initrd {
        push("-initrd", initrd.clone());
    }
    if let Some(append) = &spec.append {
        push("-append", append.clone());
    }
    push("-qmp", format!("unix:{},server=on,wait=off", files.qmp));
    push("-serial", format!("file:{}", files.serial));
    push("-display", String::from("none"));
    push("-pidfile", files.pidfile.clone());
    argv.push(String::from("-daemonize"));
    argv.extend(spec.extra.iter().cloned());
    argv
}

/// The CPU list of one host NUMA node.
pub async fn node_cpus(config: &Config, node: u32) -> Result<String> {
    attr::text(&format!(
        "{}/devices/system/node/node{node}/cpulist",
        config.sysfs
    ))
    .await
}

/// How many CPUs a `cpulist` names.
pub fn cpu_count(list: &str) -> u32 {
    list.split(',')
        .filter_map(|range| {
            let (low, high) = range.split_once('-').unwrap_or((range, range));
            let (low, high) = (
                low.trim().parse::<u32>().ok()?,
                high.trim().parse::<u32>().ok()?,
            );
            Some(high.saturating_sub(low).saturating_add(1))
        })
        .sum()
}

/// The cgroup of one VM.
pub fn group_of(config: &Config, id: &str) -> Group {
    Group::named(config, &format!("vm-{id}"))
}

async fn host_architecture(config: &Config) -> Result<String> {
    let uname = process::run(config, "uname", &["-m"]).await?.success()?;
    let arch = uname.stdout.trim();
    if arch.is_empty()
        || !arch
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        bail!(InvalidData, "uname did not report a valid machine architecture");
    }
    // QEMU groups the kernel's architecture variants under one binary.
    Ok(String::from(match arch {
        "i386" | "i486" | "i586" | "i686" => "i386",
        "armv5tel" | "armv6l" | "armv7l" | "armv8l" => "arm",
        "ppc64le" => "ppc64",
        _ => arch,
    }))
}

pub(crate) async fn resolve_machine(
    config: &Config,
    spec: &mut VmSpec,
) -> Result<()> {
    if !spec.machine.is_empty() {
        return Ok(());
    }
    let arch = host_architecture(config).await?;
    set_default_machine(spec, &arch)
}

fn set_default_machine(spec: &mut VmSpec, arch: &str) -> Result<()> {
    let machine = match arch {
        "x86_64" | "i386" => "q35,accel=kvm,kernel-irqchip=split",
        "aarch64" | "arm" => "virt,accel=kvm",
        _ => bail!(Unsupported, "Set a QEMU machine for architecture {arch}"),
    };
    spec.machine = String::from(machine);
    Ok(())
}

/// Starts the VM of a lease: cgroup on the NUMA node, `cgexec` + qemu
/// daemonized, and the pid from its pidfile.
pub async fn start(
    config: &Config,
    id: &str,
    spec: &VmSpec,
    functions: &[Passthrough],
) -> Result<Running> {
    let mut resolved = spec.clone();
    let arch = if resolved.qemu.is_empty() || resolved.machine.is_empty() {
        host_architecture(config).await?
    } else {
        String::new()
    };
    if resolved.machine.is_empty() {
        set_default_machine(&mut resolved, &arch)?;
    }
    if resolved.qemu.is_empty() {
        resolved.qemu = format!("qemu-system-{arch}");
    }
    let qemu = process::resolve(config, &resolved.qemu).await?;
    let spec = &resolved;
    let numa = spec.numa.or_else(|| shared_numa(functions));
    let memory = memory(config, numa, spec).await?;
    let mut group = group_of(config, id);
    let mut vcpus = spec.vcpus;
    if let Some(node) = numa {
        let cpus = node_cpus(config, node).await?;
        if vcpus == 0 {
            vcpus = cpu_count(&cpus);
        }
        group.cpus = Some(cpus);
        group.mems = memory.mems(config).await?;
    }
    if vcpus == 0 {
        vcpus = 1;
    }
    attr::mkdir(&config.state_path("vm")).await?;
    let files = VmFiles::of(config, id);
    let mut argv = alloc::vec![qemu];
    argv.extend(arguments(id, spec, functions, memory, vcpus, &files));
    cgroup::create(config, &group).await?;
    let mut command: Vec<String> = alloc::vec![
        process::resolve(config, "cgexec").await?,
        String::from("-g"),
        group.cgexec_spec(),
    ];
    command.extend(argv.iter().cloned());
    let args: Vec<&str> = command.iter().skip(1).map(String::as_str).collect();
    let exit = {
        let spawned = process::spawn(config, &command[0], &args).await?;
        let deadline = Duration::from_secs(config.ready_secs);
        let code = process::wait(config, spawned.handle, deadline).await?;
        let stderr = attr::read(&spawned.stderr).await.unwrap_or_default();
        if let Err(error) = attr::unlink(&spawned.stdout).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove the standard output file: {error}"
            );
        }
        if let Err(error) = attr::unlink(&spawned.stderr).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove the standard error file: {error}"
            );
        }
        (code, String::from_utf8_lossy(&stderr).into_owned())
    };
    match exit {
        (Some(0), _) => {}
        (code, stderr) => {
            if let Err(error) = cgroup::remove(config, &group).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to remove a control group: {error}"
                );
            }
            bail!(
                Other,
                "qemu for lease {id} exits {code:?}: {}",
                stderr.trim()
            );
        }
    }
    let pid = loop_pid(config, &files.pidfile).await?;
    Ok(Running {
        id: String::from(id),
        pid,
        numa,
        vcpus,
        group,
        files,
        argv,
        ssh: spec.ssh.clone(),
    })
}

/// Reads the pidfile once qemu writes it.
async fn loop_pid(config: &Config, pidfile: &str) -> Result<u32> {
    let start = process::now_ms().await?;
    let limit = i64::try_from(config.ready_secs.saturating_mul(1000))
        .unwrap_or(i64::MAX);
    loop {
        if let Some(pid) = attr::text_opt(pidfile)
            .await?
            .and_then(|text| text.parse().ok())
        {
            return Ok(pid);
        }
        if process::now_ms().await?.saturating_sub(start) >= limit {
            bail!(TimedOut, "{pidfile} stays empty");
        }
        builtins::time::sleep(Duration::from_millis(config.poll_ms)).await?;
    }
}

/// Stops the VM of a lease by killing its cgroup and removes its files.
pub async fn stop(config: &Config, id: &str) -> Result<usize> {
    let group = group_of(config, id);
    let killed = cgroup::remove_counted(config, &group).await?;
    let files = VmFiles::of(config, id);
    for path in [&files.pidfile, &files.qmp] {
        if let Err(error) = attr::unlink(path).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove a VM file: {error}"
            );
        }
    }
    Ok(killed)
}

/// Answers whether the VM of a lease runs.
pub async fn running(config: &Config, id: &str) -> bool {
    let group = group_of(config, id);
    cgroup::procs(config, &group)
        .await
        .is_ok_and(|procs| !procs.is_empty())
}
