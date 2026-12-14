//! The node configuration polylogy-control reads from the service or account.
//!
//! Missing state uses the service environment or the account state directory.

use alloc::{format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::error::ErrorKind;

use crate::{
    attr,
    fault::{Result, bail},
};

/// The control fields of the node configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    /// Directory of the lease ledger, classes, process output and VM files.
    pub state: String,
    /// The sysfs mount. An omitted value uses the kernel mount table.
    pub sysfs: String,
    /// The device filesystem mount. An omitted value uses the kernel mount
    /// table, including the device tmpfs used in containers.
    pub devfs: String,
    /// The procfs mount. An omitted value uses the kernel mount table.
    pub procfs: String,
    /// The host machine ID file supplied by the account configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine_id_file: Option<String>,
    /// The host OS release file supplied by the account configuration.
    pub os_release_file: Option<String>,
    /// The cgroup v2 mount. An omitted value uses the kernel mount table.
    pub cgroup: String,
    /// The cgroup every polylogy launch nests under.
    pub cgroup_parent: String,
    /// Directories a tool name resolves in, first match first.
    /// An omitted value uses the host process's absolute PATH entries.
    pub tool_dirs: Option<Vec<String>>,
    /// Lease lifetime between renewals.
    pub lease_ttl_secs: u64,
    /// Interval of every readiness poll.
    pub poll_ms: u64,
    /// Deadline of a readiness wait.
    pub ready_secs: u64,
    /// Deadline of a tool run.
    pub tool_secs: u64,
    /// The holder name written into mkdir-protocol locks. An omitted value
    /// uses the effective user ID of the process.
    pub owner: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state: String::new(),
            sysfs: String::new(),
            devfs: String::new(),
            procfs: String::new(),
            machine_id_file: None,
            os_release_file: None,
            cgroup: String::new(),
            cgroup_parent: String::from("polylogy"),
            tool_dirs: None,
            lease_ttl_secs: 600,
            poll_ms: 50,
            ready_secs: 60,
            tool_secs: 120,
            owner: String::new(),
        }
    }
}

impl Config {
    /// Reads the service or account configuration, or uses defaults.
    pub async fn load() -> Result<Self> {
        match configuration_path().await? {
            Some(path) => Self::load_from(&path).await,
            None => {
                let mut config = Self::default();
                config.resolve_host_defaults().await?;
                Ok(config)
            }
        }
    }

    /// Reads one configuration file, or the defaults when it is absent.
    pub async fn load_from(path: &str) -> Result<Self> {
        let mut config: Self = match attr::read(path).await {
            Ok(bytes) => ::serde_json::from_slice(&bytes)?,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Self::default()
            }
            Err(error) => return Err(error),
        };
        config.resolve_host_defaults().await?;
        Ok(config)
    }

    /// Resolves omitted filesystem paths using the kernel mount table.
    pub async fn resolve_host_defaults(&mut self) -> Result<()> {
        if self.procfs.is_empty()
            || self.sysfs.is_empty()
            || self.devfs.is_empty()
        {
            let path = self.proc_path("mountinfo");
            let table = attr::text(&path).await?;
            if self.procfs.is_empty() {
                self.procfs = Mount::procfs(&table, self.proc_root())
                    .ok_or_else(|| {
                        crate::fault::Fault::new(
                            ErrorKind::NotFound,
                            format!("No procfs mount in {path}"),
                        )
                    })?;
            }
            if self.sysfs.is_empty() {
                self.sysfs = Mount::find(&table, "sysfs").ok_or_else(|| {
                    crate::fault::Fault::new(
                        ErrorKind::NotFound,
                        format!("No sysfs mount in {path}"),
                    )
                })?;
            }
            if self.devfs.is_empty() {
                self.devfs = device_mount(&table).await.ok_or_else(|| {
                    crate::fault::Fault::new(
                        ErrorKind::NotFound,
                        format!("No device filesystem mount in {path}"),
                    )
                })?;
            }
        }
        if self.state.is_empty() {
            let path = self.proc_path("environ");
            let environment = attr::read(&path).await?;
            self.state = state_from_environment(&environment)?;
        }
        Ok(())
    }

    pub(crate) fn proc_path(&self, file: &str) -> String {
        format!("{}/self/{file}", self.proc_root().trim_end_matches('/'))
    }

    pub(crate) fn proc_root(&self) -> &str {
        if self.procfs.is_empty() {
            // Linux exposes the calling process and its mount table here.
            "/proc"
        } else {
            &self.procfs
        }
    }

    pub(crate) async fn lock_owner(&self) -> Result<String> {
        if !self.owner.is_empty() {
            return Ok(self.owner.clone());
        }
        let status = attr::text(&self.proc_path("status")).await?;
        let uid = status.lines().find_map(|line| {
            line.strip_prefix("Uid:")?
                .split_ascii_whitespace()
                .nth(1)?
                .parse::<u32>()
                .ok()
        });
        match uid {
            Some(uid) => Ok(format!("uid:{uid}")),
            None => {
                bail!(InvalidData, "No effective user ID in process status")
            }
        }
    }

    /// The directory of one PCI function.
    pub fn device(&self, function: &str) -> String {
        format!("{}/bus/pci/devices/{function}", self.sysfs)
    }

    /// The directory of one PCI driver.
    pub fn driver(&self, driver: &str) -> String {
        format!("{}/bus/pci/drivers/{driver}", self.sysfs)
    }

    /// The directory of one kernel module.
    pub fn module(&self, module: &str) -> String {
        format!("{}/module/{module}", self.sysfs)
    }

    /// One path under the state directory.
    pub fn state_path(&self, name: &str) -> String {
        format!("{}/{name}", self.state)
    }

    /// Reads the account setting, `POLYLOGY_OS_RELEASE_FILE`, the service
    /// credential, or the operating system's release file.
    pub async fn os_release(&self) -> Result<Option<String>> {
        let environment = if self.os_release_file.is_none() {
            attr::read(&self.proc_path("environ")).await.ok()
        } else {
            None
        };
        let environment = environment.as_deref().unwrap_or_default();
        let path = self.os_release_file.as_deref().or_else(|| {
            environment_value(environment, "POLYLOGY_OS_RELEASE_FILE")
                .filter(|path| !path.is_empty())
        });
        if let Some(path) = path {
            if !path.starts_with('/') {
                bail!(
                    InvalidInput,
                    "The OS release file path must be absolute"
                );
            }
            return attr::text(path).await.map(Some);
        }
        if let Some(path) = credential_path(environment, "os-release")
            && let Some(release) = attr::text_opt(&path).await?
        {
            return Ok(Some(release));
        }
        // The service may expose the release file or its directory.
        let installed = ["/etc/os-release", "/usr/lib/os-release"];
        let table = attr::text(&self.proc_path("mountinfo")).await.ok();
        for source in installed {
            for path in Mount::read_only_files(
                table.as_deref().unwrap_or_default(),
                source,
            ) {
                if let Some(release) = attr::text_opt(&path).await? {
                    return Ok(Some(release));
                }
            }
        }
        // os-release(5) gives the administrator's file precedence.
        for path in installed {
            if let Some(release) = attr::text_opt(path).await? {
                return Ok(Some(release));
            }
        }
        Ok(None)
    }
}

pub(crate) struct Mount<'a> {
    id: &'a str,
    parent: &'a str,
    root: &'a str,
    directory: &'a str,
    options: &'a str,
    filesystem: &'a str,
}

impl<'a> Mount<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let (mount, filesystem) = line.split_once(" - ")?;
        let mut fields = mount.split_ascii_whitespace();
        let id = fields.next()?;
        let parent = fields.next()?;
        fields.next()?; // Device major:minor.
        let root = fields.next()?;
        let directory = fields.next().filter(|path| path.starts_with('/'))?;
        let options = fields.next()?;
        let filesystem = filesystem.split_ascii_whitespace().next()?;
        Some(Self {
            id,
            parent,
            root,
            directory,
            options,
            filesystem,
        })
    }

    fn path(&self) -> String {
        // Decode backslashes last so an escaped backslash stays literal.
        self.directory
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    }

    fn read_only_files(
        table: &'a str,
        source: &'a str,
    ) -> impl Iterator<Item = String> + 'a {
        // A file mount takes precedence, followed by its closest ancestors.
        core::iter::once(source.len())
            .chain(source.rmatch_indices('/').map(|(end, _)| end))
            .filter(|end| *end != 0)
            .flat_map(move |end| {
                let (root, suffix) = source.split_at(end);
                table
                    .lines()
                    .filter_map(Self::parse)
                    .filter(move |mount| {
                        mount.root == root
                            && mount
                                .options
                                .split(',')
                                .any(|option| option == "ro")
                    })
                    .map(move |mount| {
                        let path = mount.path();
                        if suffix.is_empty() {
                            path
                        } else {
                            format!("{}{suffix}", path.trim_end_matches('/'))
                        }
                    })
            })
    }

    pub(crate) fn find(table: &'a str, filesystem: &str) -> Option<String> {
        let mut mounts = table
            .lines()
            .filter_map(Self::parse)
            .filter(|mount| mount.filesystem == filesystem);
        let first = mounts.next()?;
        let mount = if first.root == "/" {
            first
        } else {
            mounts.find(|mount| mount.root == "/").unwrap_or(first)
        };
        Some(mount.path())
    }

    fn procfs(table: &'a str, bootstrap: &str) -> Option<String> {
        // The mount that supplied the table exposes its PID namespace.
        table
            .lines()
            .filter_map(Self::parse)
            .find(|mount| {
                mount.filesystem == "proc" && mount.directory == bootstrap
            })
            .map(|mount| mount.path())
            .or_else(|| Self::find(table, "proc"))
    }
}

async fn device_mount(table: &str) -> Option<String> {
    let mounts: Vec<_> = table.lines().filter_map(Mount::parse).collect();
    // A devpts mount can sit under either devtmpfs or a container's tmpfs.
    // A visible null device distinguishes the device directory from a
    // standalone devpts mount under another tmpfs.
    for pts in mounts
        .iter()
        .filter(|mount| mount.filesystem == "devpts" && mount.root == "/")
    {
        let device = mounts.iter().find(|mount| {
            mount.id == pts.parent
                && mount.root == "/"
                && matches!(mount.filesystem, "devtmpfs" | "tmpfs")
        });
        if let Some(device) = device {
            let path = device.path();
            if has_null_device(&path).await {
                return Some(path);
            }
        }
    }
    if let Some(path) = Mount::find(table, "devtmpfs") {
        return Some(path);
    }
    // A container can expose its device filesystem without mounting devpts.
    for mount in mounts.iter().filter(|mount| {
        mount.root == "/"
            && mount.filesystem == "tmpfs"
            && !mount.options.split(',').any(|option| option == "nodev")
    }) {
        let path = mount.path();
        if has_null_device(&path).await {
            return Some(path);
        }
    }
    None
}

async fn has_null_device(directory: &str) -> bool {
    let path = format!("{}/null", directory.trim_end_matches('/'));
    attr::metadata(&path).await.is_ok_and(|metadata| {
        matches!(metadata.ty(), wasm_direct_core::fs::FileType::CharDevice)
    })
}

/// Resolves the node configuration from the service and account environment.
pub async fn configuration_path() -> Result<Option<String>> {
    service_configuration_path("POLYLOGY_CONFIG", "polylogy", "config.json")
        .await
}

/// Resolves a configuration file from an explicit service setting, systemd's
/// configuration directories, account and system XDG directories, or a
/// read-only configuration file mounted by the service.
pub async fn service_configuration_path(
    variable: &str,
    application: &str,
    file: &str,
) -> Result<Option<String>> {
    let mut host = Config::default();
    let mounts = attr::text(&host.proc_path("mountinfo")).await.ok();
    if let Some(table) = &mounts {
        if let Some(procfs) = Mount::procfs(table, host.proc_root()) {
            host.procfs = procfs;
        }
    }
    let environment = match attr::read(&host.proc_path("environ")).await {
        Ok(environment) => environment,
        Err(error) if *error.kind() == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    let absolute = |name| {
        environment_value(&environment, name)
            .filter(|path| path.starts_with('/'))
    };
    if let Some(path) = absolute(variable) {
        return Ok(Some(String::from(path)));
    }
    let directories = |name| {
        environment_value(&environment, name)
            .into_iter()
            .flat_map(|value| value.split(':'))
            .filter(|path| path.starts_with('/'))
    };
    let service = directories("CONFIGURATION_DIRECTORY")
        .map(|dir| format!("{}/{file}", dir.trim_end_matches('/')));
    let account = absolute("XDG_CONFIG_HOME").map(String::from).or_else(|| {
        absolute("HOME")
            .map(|dir| format!("{}/.config", dir.trim_end_matches('/')))
    });
    let xdg = account
        .as_deref()
        .into_iter()
        .chain(directories("XDG_CONFIG_DIRS"))
        .map(|dir| {
            format!("{}/{application}/{file}", dir.trim_end_matches('/'))
        });
    let mut preferred = None;
    for path in service.chain(xdg) {
        match attr::metadata(&path).await {
            Ok(_) => return Ok(Some(path)),
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                preferred.get_or_insert(path);
            }
            Err(error) => return Err(error),
        }
    }
    let suffix = format!("/{application}/{file}");
    let mounted = mounts
        .iter()
        .flat_map(|table| table.lines())
        .filter_map(Mount::parse)
        .filter(|mount| {
            mount.root.rsplit('/').next() == Some(file)
                && mount.options.split(',').any(|option| option == "ro")
        })
        .map(|mount| mount.path())
        .filter(|path| path.ends_with(&suffix));
    for path in mounted {
        match attr::metadata(&path).await {
            Ok(_) => return Ok(Some(path)),
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(preferred)
}

fn environment_value<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
    environment.split(|byte| *byte == 0).find_map(|entry| {
        let (key, value) = core::str::from_utf8(entry).ok()?.split_once('=')?;
        (key == name).then_some(value)
    })
}

fn credential_path(environment: &[u8], name: &str) -> Option<String> {
    let directory = environment_value(environment, "CREDENTIALS_DIRECTORY")
        .filter(|directory| directory.starts_with('/'))?;
    Some(format!("{}/{name}", directory.trim_end_matches('/')))
}

impl Config {
    /// Reads the account's machine ID file or discovers the installed ID
    /// using this configuration's process filesystem.
    pub async fn machine_id(&self) -> Result<String> {
        if let Some(path) = self.machine_id_file.as_deref() {
            return configured_machine_id(path).await;
        }
        let mut host = self.clone();
        if host.procfs.is_empty() {
            let table = attr::text(&host.proc_path("mountinfo")).await.ok();
            if let Some(procfs) = table
                .as_deref()
                .and_then(|table| Mount::procfs(table, host.proc_root()))
            {
                host.procfs = procfs;
            }
        }
        machine_id_in(&host).await
    }
}

async fn machine_id_in(host: &Config) -> Result<String> {
    // Linux machine-id(5) and the legacy D-Bus installation location.
    const INSTALLED: [&str; 2] =
        ["/etc/machine-id", "/var/lib/dbus/machine-id"];
    let environment = attr::read(&host.proc_path("environ")).await;
    if let Some(path) = environment.as_ref().ok().and_then(|environment| {
        environment.split(|&byte| byte == 0).find_map(|entry| {
            entry.strip_prefix(b"WASM_DIRECT_MACHINE_ID_FILE=")
        })
    }) {
        let path = core::str::from_utf8(path).unwrap_or_default();
        return configured_machine_id(path).await;
    }
    let environment = match environment {
        Ok(environment) => environment,
        Err(error)
            if matches!(
                *error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    let mut paths = Vec::new();
    if let Some(path) = credential_path(&environment, "machine-id") {
        paths.push(path);
    }
    let table = attr::text(&host.proc_path("mountinfo")).await.ok();
    for source in INSTALLED {
        for path in
            Mount::read_only_files(table.as_deref().unwrap_or_default(), source)
        {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    let mut observed: Option<String> = None;
    for path in paths {
        if let Some(id) = attr::text_opt(&path).await? {
            if !valid_machine_id(&id) {
                bail!(InvalidData, "The service machine ID is invalid");
            }
            if observed
                .as_ref()
                .is_some_and(|previous| !previous.eq_ignore_ascii_case(&id))
            {
                bail!(InvalidData, "The service machine ID sources disagree");
            }
            observed.get_or_insert(id);
        }
    }
    if let Some(id) = observed {
        return Ok(id);
    }
    for path in INSTALLED {
        if let Some(id) = attr::text_opt(path).await?
            && valid_machine_id(&id)
        {
            return Ok(id);
        }
    }
    bail!(NotFound, "No installed or service machine ID")
}

async fn configured_machine_id(path: &str) -> Result<String> {
    if !path.starts_with('/') {
        bail!(InvalidInput, "The machine ID file path must be absolute");
    }
    let id = attr::text(path).await?;
    if !valid_machine_id(&id) {
        bail!(InvalidData, "The configured machine ID is invalid");
    }
    Ok(id)
}

fn valid_machine_id(id: &str) -> bool {
    id.len() == 32
        && id.bytes().all(|byte| byte.is_ascii_hexdigit())
        && u128::from_str_radix(id, 16)
            .is_ok_and(|id| !matches!(id, u128::MIN | u128::MAX))
}

/// Resolves the state directory from the host process's startup environment.
fn state_from_environment(environment: &[u8]) -> Result<String> {
    let value = |name| environment_value(environment, name);
    let absolute = |name| value(name).filter(|path| path.starts_with('/'));
    let directory =
        |name| value(name)?.split(':').find(|path| path.starts_with('/'));
    if let Some(path) = absolute("POLYLOGY_STATE_DIR")
        .or_else(|| directory("STATE_DIRECTORY"))
        .or_else(|| directory("RUNTIME_DIRECTORY"))
    {
        Ok(String::from(path))
    } else if let Some(path) = absolute("XDG_STATE_HOME") {
        Ok(format!("{}/polylogy", path.trim_end_matches('/')))
    } else if let Some(path) = absolute("HOME") {
        Ok(format!(
            "{}/.local/state/polylogy",
            path.trim_end_matches('/')
        ))
    } else {
        bail!(
            NotFound,
            "Polylogy state directory is missing from configuration and environment"
        )
    }
}
