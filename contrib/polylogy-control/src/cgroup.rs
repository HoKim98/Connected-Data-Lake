//! cgroup v2 groups for launches: create and configure through cgroupfs
//! writes with read-back, kill through `cgroup.kill`, remove through
//! `rmdir`.

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::time::Duration;

use serde::{Deserialize, Serialize};
use wasm_direct_core::builtins;

use crate::{
    attr,
    config::Config,
    consts::cgroup::CONTROLLERS,
    fault::{Result, bail},
    process,
};

/// One cgroup and the limits it carries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Group {
    /// The path below the cgroup mount, `cgroup_parent/<name>` by default.
    pub path: String,
    /// `cpuset.cpus`.
    pub cpus: Option<String>,
    /// `cpuset.mems`.
    pub mems: Option<String>,
    /// `memory.max` in bytes.
    pub memory_max: Option<u64>,
    /// `pids.max`.
    pub pids_max: Option<u64>,
    /// `cpu.weight`.
    pub cpu_weight: Option<u64>,
}

impl Group {
    /// A group named `name` below the configured parent.
    pub fn named(config: &Config, name: &str) -> Self {
        Self {
            path: format!("{}/{name}", config.cgroup_parent),
            ..Self::default()
        }
    }

    /// The directory of the group.
    pub async fn dir(&self, config: &Config) -> Result<String> {
        let mount = mount(config).await?;
        Ok(format!("{}/{}", mount.trim_end_matches('/'), self.path))
    }

    /// The controller list `cgexec -g` takes.
    pub fn cgexec_spec(&self) -> String {
        format!("{}:{}", CONTROLLERS.join(","), self.path)
    }
}

/// Uses the configured mount or the cgroup v2 entry visible to this process.
async fn mount(config: &Config) -> Result<Cow<'_, str>> {
    if !config.cgroup.is_empty() {
        return Ok(Cow::Borrowed(&config.cgroup));
    }
    let path =
        format!("{}/self/mountinfo", config.procfs.trim_end_matches('/'));
    let table = attr::text(&path).await?;
    let mut mounts = table.lines().filter_map(|line| {
        let (mount, filesystem) = line.split_once(" - ")?;
        if filesystem.split_ascii_whitespace().next()? != "cgroup2" {
            return None;
        }
        let mut fields = mount.split_ascii_whitespace().skip(3);
        let root = fields.next()?;
        let directory = fields.next().filter(|path| path.starts_with('/'))?;
        Some((root, directory))
    });
    let Some(first) = mounts.next() else {
        bail!(NotFound, "No cgroup v2 mount in {path}");
    };
    // A subtree bind mount can precede the mount of the complete hierarchy.
    let (_, directory) = if first.0 == "/" {
        first
    } else {
        mounts.find(|(root, _)| *root == "/").unwrap_or(first)
    };
    // Decode backslashes last so a literal escape sequence stays literal.
    Ok(Cow::Owned(
        directory
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\"),
    ))
}

/// The file/value pairs a group configures.
fn settings(group: &Group) -> Vec<(&'static str, String)> {
    let mut settings = Vec::new();
    if let Some(cpus) = &group.cpus {
        settings.push(("cpuset.cpus", cpus.clone()));
    }
    if let Some(mems) = &group.mems {
        settings.push(("cpuset.mems", mems.clone()));
    }
    if let Some(bytes) = group.memory_max {
        settings.push(("memory.max", format!("{bytes}")));
    }
    if let Some(count) = group.pids_max {
        settings.push(("pids.max", format!("{count}")));
    }
    if let Some(weight) = group.cpu_weight {
        settings.push(("cpu.weight", format!("{weight}")));
    }
    settings
}

/// Creates the group with its parents' controllers enabled, writes each
/// setting and reads each back.
pub async fn create(config: &Config, group: &Group) -> Result<Vec<String>> {
    let mut readings = Vec::new();
    let mut dir = String::from(mount(config).await?.trim_end_matches('/'));
    let segments: Vec<&str> = group
        .path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for segment in &segments {
        let control = format!("{dir}/cgroup.subtree_control");
        let enabled = attr::text(&control).await?;
        for controller in CONTROLLERS {
            if !enabled.split(' ').any(|name| name == controller) {
                attr::write(&control, format!("+{controller}").as_bytes())
                    .await?;
            }
        }
        dir = format!("{dir}/{segment}");
        attr::mkdir(&dir).await?;
    }
    for (file, value) in settings(group) {
        let path = format!("{dir}/{file}");
        attr::write(&path, value.as_bytes()).await?;
        let read = attr::text(&path).await?;
        readings.push(format!("{file}={read}"));
    }
    Ok(readings)
}

/// The process ids inside the group.
pub async fn procs(config: &Config, group: &Group) -> Result<Vec<u32>> {
    read_procs(&group.dir(config).await?).await
}

async fn read_procs(dir: &str) -> Result<Vec<u32>> {
    let text = attr::text(&format!("{dir}/cgroup.procs")).await?;
    Ok(text
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect())
}

/// Kills every process of the group and waits until the group is empty.
pub async fn kill(config: &Config, group: &Group) -> Result<usize> {
    kill_at(config, &group.dir(config).await?).await
}

async fn kill_at(config: &Config, dir: &str) -> Result<usize> {
    if !attr::exists(dir).await {
        return Ok(0);
    }
    let before = read_procs(dir).await?.len();
    if before > 0 {
        attr::write(&format!("{dir}/cgroup.kill"), b"1").await?;
    }
    let start = process::now_ms().await?;
    let limit = i64::try_from(config.ready_secs.saturating_mul(1000))
        .unwrap_or(i64::MAX);
    while !read_procs(dir).await?.is_empty() {
        if process::now_ms().await?.saturating_sub(start) >= limit {
            bail!(TimedOut, "{dir} keeps processes after cgroup.kill");
        }
        builtins::time::sleep(Duration::from_millis(config.poll_ms)).await?;
    }
    Ok(before)
}

/// Kills and removes the group.
pub async fn remove(config: &Config, group: &Group) -> Result<()> {
    remove_counted(config, group).await.map(drop)
}

pub(crate) async fn remove_counted(
    config: &Config,
    group: &Group,
) -> Result<usize> {
    let dir = group.dir(config).await?;
    if !attr::exists(&dir).await {
        return Ok(0);
    }
    let killed = kill_at(config, &dir).await?;
    attr::rmdir(&dir).await?;
    Ok(killed)
}
