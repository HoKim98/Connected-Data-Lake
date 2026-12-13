//! Kernel state the availability report reads: loaded modules, file locks
//! and their holders, the kernel users of block devices, and VFIO group use.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::IntoRawFd, fs::FileOptions, path::PathBuf,
};

use crate::{
    consts::kernel::{BLOCK, DEVICE_CHAIN},
    sysfs,
};

/// One loaded module from `/proc/modules`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    pub size: u64,
    pub refcount: i64,
    pub users: Vec<String>,
    pub state: String,
}

/// Reads `/proc/modules`.
pub async fn modules() -> Vec<Module> {
    modules_in(&sysfs::proc_root().await).await
}

pub(crate) async fn modules_in(procfs: &str) -> Vec<Module> {
    let text = sysfs::proc_text(&sysfs::join(procfs, "modules"))
        .await
        .unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?.to_string();
            let size = fields.next()?.parse().ok()?;
            let refcount = fields.next()?.parse().unwrap_or(-1);
            let users = fields
                .next()?
                .split(',')
                .filter(|user| !user.is_empty() && *user != "-")
                .map(ToString::to_string)
                .collect();
            let state = fields.next()?.to_string();
            Some(Module {
                name,
                size,
                refcount,
                users,
                state,
            })
        })
        .collect()
}

/// One granted lock from `/proc/locks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lock {
    /// `FLOCK`, `POSIX`, `OFDLCK`, `LEASE` or `DELEG`.
    pub kind: String,
    /// `READ` or `WRITE`.
    pub access: String,
    pub pid: i64,
    /// Device numbers and inode of the locked file.
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
}

/// Reads the granted locks of `/proc/locks`.
pub async fn locks() -> Vec<Lock> {
    locks_in(&sysfs::proc_root().await).await
}

pub(crate) async fn locks_in(procfs: &str) -> Vec<Lock> {
    let text = sysfs::proc_text(&sysfs::join(procfs, "locks"))
        .await
        .unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // A waiter carries `->` after the ordinal.
            if fields.get(1) == Some(&"->") {
                return None;
            }
            let kind = (*fields.get(1)?).to_string();
            let access = (*fields.get(3)?).to_string();
            let pid = fields.get(4)?.parse().ok()?;
            let mut ids = fields.get(5)?.split(':');
            let major = u32::from_str_radix(ids.next()?, 16).ok()?;
            let minor = u32::from_str_radix(ids.next()?, 16).ok()?;
            let inode = ids.next()?.parse().ok()?;
            Some(Lock {
                kind,
                access,
                pid,
                major,
                minor,
                inode,
            })
        })
        .collect()
}

/// The device numbers and inode of one file, as `/proc/locks` names it.
///
/// The file opens read-only; `/proc/self/fdinfo` answers its inode and mount
/// id, and `/proc/self/mountinfo` turns the mount id into device numbers.
pub async fn file_id(path: &str) -> Option<(u32, u32, u64)> {
    file_id_in(&sysfs::proc_root().await, path).await
}

async fn file_id_in(procfs: &str, path: &str) -> Option<(u32, u32, u64)> {
    let path = PathBuf::try_from(path).ok()?;
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&path, options)
        .await
        .ok()?
        .into_raw_fd();
    let fdinfo = sysfs::join(procfs, &alloc::format!("self/fdinfo/{fd}"));
    let info = sysfs::proc_text(&fdinfo).await;
    if let Err(error) = builtins::pipe::close(fd).await {
        ::wasm_direct_core::tracing::warn!(
            "failed to close a descriptor: {error}"
        );
    }
    let info = sysfs::pairs(&info?.replace(":\t", "=").replace(": ", "="));
    let inode: u64 = info.get("ino")?.parse().ok()?;
    let mount: u64 = info.get("mnt_id")?.parse().ok()?;
    let mountinfo =
        sysfs::proc_text(&sysfs::join(procfs, "self/mountinfo")).await?;
    let (major, minor) = mountinfo.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let id: u64 = fields.next()?.parse().ok()?;
        let _parent = fields.next()?;
        let (major, minor) = fields.next()?.split_once(':')?;
        (id == mount)
            .then(|| Some((major.parse().ok()?, minor.parse().ok()?)))?
    })?;
    Some((major, minor, inode))
}

/// The processes holding a lock on one file.
pub async fn holders(path: &str, locks: &[Lock]) -> Vec<i64> {
    holders_in(&sysfs::proc_root().await, path, locks).await
}

pub(crate) async fn holders_in(
    procfs: &str,
    path: &str,
    locks: &[Lock],
) -> Vec<i64> {
    let Some((major, minor, inode)) = file_id_in(procfs, path).await else {
        return Vec::new();
    };
    let mut pids: Vec<i64> = locks
        .iter()
        .filter(|lock| {
            lock.major == major && lock.minor == minor && lock.inode == inode
        })
        .map(|lock| lock.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// One kernel user of a block device of a PCI function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockUse {
    /// The PCI function the device sits under.
    pub bdf: String,
    /// The block device name under `/sys/class/block`.
    pub device: String,
    /// The mount point of a file system on the device, `swap` for a swap
    /// area, or the block device stacked on it.
    pub user: String,
}

/// The PCI function one block device sits under: the first `PCI_SLOT_NAME`
/// its `device` links lead to.
async fn function(dir: &str) -> Option<String> {
    let mut path = String::from(dir);
    for _ in 0..DEVICE_CHAIN {
        path = sysfs::join(&path, "device");
        let uevent = sysfs::text(&sysfs::join(&path, "uevent")).await?;
        if let Some(bdf) = sysfs::pairs(&uevent).remove("PCI_SLOT_NAME") {
            return Some(bdf);
        }
    }
    None
}

/// Reads the kernel users of the block devices of every PCI function: the
/// mounts of `/proc/self/mountinfo`, the swap areas of `/proc/swaps` and the
/// devices under `holders`, for each disk and each of its partitions.
pub async fn block_uses() -> Vec<BlockUse> {
    let procfs = sysfs::proc_root().await;
    block_uses_in(&procfs, &sysfs::sys_root(&procfs).await).await
}

pub(crate) async fn block_uses_in(procfs: &str, sys: &str) -> Vec<BlockUse> {
    let block = sysfs::join(sys, BLOCK);
    let mountinfo = sysfs::proc_text(&sysfs::join(procfs, "self/mountinfo"))
        .await
        .unwrap_or_default();
    let mounts: Vec<(&str, &str)> = mountinfo
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ids = fields.nth(2)?;
            let point = fields.nth(1)?;
            Some((ids, point))
        })
        .collect();
    let swaps = sysfs::proc_text(&sysfs::join(procfs, "swaps"))
        .await
        .unwrap_or_default();
    // The first line names the columns.
    let swaps: Vec<&str> = swaps
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next()?.rsplit('/').next())
        .collect();
    let names = sysfs::names(&block).await;
    let mut out = Vec::new();
    for name in &names {
        let dir = sysfs::join(&block, name);
        // A partition comes in through its disk, and a virtual device leads
        // to no PCI function.
        let Some(bdf) = function(&dir).await else {
            continue;
        };
        let mut devices = vec![name.clone()];
        devices.extend(
            sysfs::names(&dir)
                .await
                .into_iter()
                .filter(|entry| names.contains(entry)),
        );
        for device in devices {
            let dir = sysfs::join(&block, &device);
            let ids = sysfs::text(&sysfs::join(&dir, "dev"))
                .await
                .unwrap_or_default();
            let mut users: Vec<String> = mounts
                .iter()
                .filter(|(mounted, _)| *mounted == ids)
                .map(|(_, point)| (*point).to_string())
                .collect();
            if swaps.contains(&device.as_str()) {
                users.push(String::from("swap"));
            }
            users.extend(sysfs::names(&sysfs::join(&dir, "holders")).await);
            for user in users {
                out.push(BlockUse {
                    bdf: bdf.clone(),
                    device: device.clone(),
                    user,
                });
            }
        }
    }
    out
}

/// The command name of one process.
pub async fn comm(pid: i64) -> Option<String> {
    comm_in(&sysfs::proc_root().await, pid).await
}

pub(crate) async fn comm_in(procfs: &str, pid: i64) -> Option<String> {
    sysfs::proc_text(&sysfs::join(procfs, &alloc::format!("{pid}/comm"))).await
}

/// The use of one VFIO group character device.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VfioGroup {
    /// `/dev/vfio/<group>` is absent: no function of the group is on VFIO.
    Absent,
    /// The group opened and closed again: no process holds it.
    Closed,
    /// The open answered `EBUSY`: a process holds the group or one of its
    /// device files.
    Open,
    /// The open answered another failure, such as a missing permission.
    Unknown,
}

/// Probes one VFIO group by opening its character device.
pub async fn vfio_group(group: u32) -> VfioGroup {
    let procfs = sysfs::proc_root().await;
    let Some(dev) = sysfs::dev_root(&procfs).await else {
        return VfioGroup::Unknown;
    };
    vfio_group_in(&dev, group).await
}

pub(crate) fn vfio_path(dev: &str, group: u32) -> String {
    sysfs::join(dev, &alloc::format!("vfio/{group}"))
}

pub(crate) async fn vfio_group_in(dev: &str, group: u32) -> VfioGroup {
    let path = vfio_path(dev, group);
    if !sysfs::exists(&path).await {
        return VfioGroup::Absent;
    }
    let Ok(path) = PathBuf::try_from(path.as_str()) else {
        return VfioGroup::Unknown;
    };
    let options = FileOptions::default().read_write();
    match builtins::fs::open_file(&path, options).await {
        Ok(fd) => {
            if let Err(error) = builtins::pipe::close(fd.into_raw_fd()).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a descriptor: {error}"
                );
            }
            VfioGroup::Closed
        }
        Err(error) if *error.kind() == ErrorKind::ResourceBusy => {
            VfioGroup::Open
        }
        Err(_) => VfioGroup::Unknown,
    }
}

/// Indexes modules by name.
pub fn by_name(modules: &[Module]) -> BTreeMap<&str, &Module> {
    modules
        .iter()
        .map(|module| (module.name.as_str(), module))
        .collect()
}
