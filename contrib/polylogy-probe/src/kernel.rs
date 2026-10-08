//! Kernel state the availability report reads: loaded modules, file locks
//! and their holders, and VFIO group use.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins, error::ErrorKind, fd::IntoRawFd, fs::FileOptions, path::PathBuf,
};

use crate::sysfs;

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
    let text = sysfs::proc_text("/proc/modules").await.unwrap_or_default();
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
    let text = sysfs::proc_text("/proc/locks").await.unwrap_or_default();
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
    let path = PathBuf::try_from(path).ok()?;
    let options = FileOptions::default().read_only();
    let fd = builtins::fs::open_file(&path, options)
        .await
        .ok()?
        .into_raw_fd();
    let info =
        sysfs::proc_text(&alloc::format!("/proc/self/fdinfo/{fd}")).await;
    let _ = builtins::pipe::close(fd).await;
    let info = sysfs::pairs(&info?.replace(":\t", "=").replace(": ", "="));
    let inode: u64 = info.get("ino")?.parse().ok()?;
    let mount: u64 = info.get("mnt_id")?.parse().ok()?;
    let mountinfo = sysfs::proc_text("/proc/self/mountinfo").await?;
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
    let Some((major, minor, inode)) = file_id(path).await else {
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

/// The command name of one process.
pub async fn comm(pid: i64) -> Option<String> {
    sysfs::proc_text(&alloc::format!("/proc/{pid}/comm")).await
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
    let path = alloc::format!("/dev/vfio/{group}");
    if !sysfs::exists(&path).await {
        return VfioGroup::Absent;
    }
    let Ok(path) = PathBuf::try_from(path.as_str()) else {
        return VfioGroup::Unknown;
    };
    let options = FileOptions::default().read_write();
    match builtins::fs::open_file(&path, options).await {
        Ok(fd) => {
            let _ = builtins::pipe::close(fd.into_raw_fd()).await;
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
