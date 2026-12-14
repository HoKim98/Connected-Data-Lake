//! Launches: a native program, a wasm-direct work or an OCI container, each
//! started through `cgexec` inside its own cgroup and through `env -i` with
//! exactly the environment the launch names, in the working directory the
//! launch names.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::{
    cgroup::{self, Group},
    config::Config,
    fault::Result,
    process::{self, Spawned},
};

/// What a launch runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "runtime",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum Runtime {
    /// A native program.
    Native { program: String, args: Vec<String> },
    /// One work of a guest module through `wasm-direct run`.
    Work {
        module: String,
        namespace: String,
        name: String,
        #[serde(default)]
        args: Vec<String>,
    },
    /// An OCI image through `podman run`.
    Oci {
        image: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        devices: Vec<String>,
    },
}

/// One launch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Launch {
    /// The launch name; the cgroup and the container carry it.
    pub name: String,
    pub runtime: Runtime,
    /// The whole environment of the launched process.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The cgroup limits; the path defaults to `cgroup_parent/<name>`.
    #[serde(default)]
    pub group: Group,
    /// The working directory of the launched process, inherited when absent.
    #[serde(default)]
    pub cwd: Option<String>,
}

/// A started launch.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Started {
    pub name: String,
    /// The cgroup the launch runs in.
    pub group: Group,
    /// Settings the cgroup reads back.
    pub settings: Vec<String>,
    /// The full command line.
    pub argv: Vec<String>,
    pub spawned: Spawned,
}

/// The command line of a launch below `cgexec` and `env -i`.
async fn command(config: &Config, launch: &Launch) -> Result<Vec<String>> {
    Ok(match &launch.runtime {
        Runtime::Native { program, args } => {
            let mut argv = Vec::with_capacity(args.len() + 1);
            argv.push(process::resolve(config, program).await?);
            argv.extend(args.iter().cloned());
            argv
        }
        Runtime::Work {
            module,
            namespace,
            name,
            args,
        } => {
            let mut argv = Vec::with_capacity(args.len() + 7);
            argv.push(process::resolve(config, "wasm-direct").await?);
            argv.push(String::from("run"));
            argv.push(String::from("--namespace"));
            argv.push(namespace.clone());
            argv.push(String::from("--name"));
            argv.push(name.clone());
            argv.extend(args.iter().cloned());
            argv.push(module.clone());
            argv
        }
        Runtime::Oci {
            image,
            args,
            devices,
        } => {
            let mut argv =
                Vec::with_capacity(args.len() + devices.len() * 2 + 6);
            argv.push(process::resolve(config, "podman").await?);
            argv.push(String::from("run"));
            argv.push(String::from("--rm"));
            argv.push(format!("--name={}", launch.name));
            argv.push(String::from("--cgroups=split"));
            for device in devices {
                argv.push(format!("--device={device}"));
            }
            argv.push(image.clone());
            argv.extend(args.iter().cloned());
            argv
        }
    })
}

/// Creates the cgroup and starts the launch inside it.
pub async fn start(config: &Config, launch: &Launch) -> Result<Started> {
    let mut group = launch.group.clone();
    if group.path.is_empty() {
        group.path = Group::named(config, &launch.name).path;
    }
    let settings = cgroup::create(config, &group).await?;
    let mut argv = Vec::new();
    argv.push(process::resolve(config, "cgexec").await?);
    argv.push(String::from("-g"));
    argv.push(group.cgexec_spec());
    argv.push(process::resolve(config, "env").await?);
    argv.push(String::from("-i"));
    for (key, value) in &launch.env {
        argv.push(format!("{key}={value}"));
    }
    argv.extend(command(config, launch).await?);
    let args: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();
    let spawned = match launch.cwd.as_deref() {
        Some(cwd) => process::spawn_in(config, &argv[0], &args, cwd).await?,
        None => process::spawn(config, &argv[0], &args).await?,
    };
    Ok(Started {
        name: launch.name.clone(),
        group,
        settings,
        argv,
        spawned,
    })
}

/// Stops a launch by killing its cgroup and removes the cgroup.
pub async fn stop(config: &Config, group: &Group) -> Result<()> {
    cgroup::remove(config, group).await
}
