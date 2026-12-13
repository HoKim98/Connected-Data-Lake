//! The probe works. Each reads one optional JSON request from standard
//! input, falls back to the service or account configuration for what the
//! request leaves out, and answers JSON on standard output.

use alloc::{format, string::String, vec::Vec};

use polylogy_graph::AcceleratorClass;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    export,
    result::Result,
};

use crate::{
    consts::works::CHUNK, discover, fragment, kube, route,
    status as availability, sysfs, tool,
};

/// The request every work reads; each field is optional.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Request {
    /// The polylogy state directory (`classes/`, `leases/`).
    state: Option<String>,
    /// Classes besides those under `<state>/classes`.
    classes: Vec<AcceleratorClass>,
    /// Whether `status` opens VFIO group devices; `false` keeps the walk on
    /// `/proc` and `/sys`.
    open_probe: Option<bool>,
    #[cfg(feature = "snmp")]
    snmp: Option<crate::snmp::crawl::Config>,
    /// Directories a tool name resolves in.
    #[serde(alias = "toolDirs")]
    tool_dirs: Option<Vec<String>>,
    /// The Kubernetes contexts `discover` reads.
    kubernetes: Option<kube::Config>,
    /// How `discover` traces the paths to them.
    paths: Option<route::Config>,
    /// The parts `discover` adds to the walk: `kubernetes`, `paths`,
    /// `network` (the SNMP crawl).
    discover: Option<Vec<String>>,
    /// Whether `discover` answers `{graph, report}` instead of the graph.
    report: bool,
}

/// The keys of the polylogy configuration the probe reads.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Config {
    state: Option<String>,
    #[cfg(feature = "snmp")]
    snmp: Option<crate::snmp::crawl::Config>,
    #[serde(rename = "toolDirs")]
    tool_dirs: Option<Vec<String>>,
    kubernetes: Option<kube::Config>,
    paths: Option<route::Config>,
    discover: Option<Vec<String>>,
}

/// Reads standard input to its end with sequential reads: a pipe has no
/// offsets to `pread` at.
async fn read_stdin() -> Result<Vec<u8>> {
    let mut input = Vec::new();
    while builtins::pipe::read(0, &mut input, CHUNK, false).await? > 0 {}
    Ok(input)
}

async fn write_stdout<T: Serialize>(answer: &T) -> Result<()> {
    let mut bytes = ::serde_json::to_vec(answer)?;
    bytes.push(b'\n');
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let count = sysfs::len_u64(rest.len());
        let written = builtins::pipe::write(rest, 1, count, false).await?;
        let Some(next) = usize::try_from(written)
            .ok()
            .filter(|written| *written > 0)
            .and_then(|written| rest.get(written..))
        else {
            bail!(WriteZero, "standard output took no bytes")
        };
        rest = next;
    }
    Ok(())
}

/// The request merged with the configuration file.
async fn request() -> Result<Request> {
    let input = read_stdin().await?;
    let mut request: Request = if input.iter().all(u8::is_ascii_whitespace) {
        Request::default()
    } else {
        ::serde_json::from_slice(&input)?
    };
    let config = read_config().await;
    if request.state.is_none() {
        request.state = config.state;
    }
    #[cfg(feature = "snmp")]
    if request.snmp.is_none() {
        request.snmp = config.snmp;
    }
    if request.tool_dirs.is_none() {
        request.tool_dirs = config.tool_dirs;
    }
    if request.kubernetes.is_none() {
        request.kubernetes = config.kubernetes;
    }
    if request.paths.is_none() {
        request.paths = config.paths;
    }
    if request.discover.is_none() {
        request.discover = config.discover;
    }
    Ok(request)
}

async fn read_config() -> Config {
    let Ok(environment) = sysfs::environment().await else {
        return Config::default();
    };
    let value = |name| environment_value(&environment, name);
    let absolute = |name| value(name).filter(|path| path.starts_with('/'));
    if let Some(path) = absolute("POLYLOGY_CONFIG") {
        return load_config(path).await.unwrap_or_default();
    }
    let directories = |name| {
        value(name)
            .into_iter()
            .flat_map(|value| value.split(':'))
            .filter(|path| path.starts_with('/'))
    };
    let service = directories("CONFIGURATION_DIRECTORY")
        .map(|dir| format!("{}/config.json", dir.trim_end_matches('/')));
    let account = absolute("XDG_CONFIG_HOME").map(String::from).or_else(|| {
        absolute("HOME")
            .map(|dir| format!("{}/.config", dir.trim_end_matches('/')))
    });
    let xdg = account
        .as_deref()
        .into_iter()
        .chain(directories("XDG_CONFIG_DIRS"))
        .map(|dir| {
            format!("{}/polylogy/config.json", dir.trim_end_matches('/'))
        });
    for path in service.chain(xdg) {
        if let Some(config) = load_config(&path).await {
            return config;
        }
    }
    Config::default()
}

async fn load_config(path: &str) -> Option<Config> {
    match sysfs::read_bytes(path).await {
        Ok(bytes) => Some(::serde_json::from_slice(&bytes).unwrap_or_default()),
        Err(error) if *error.kind() == ErrorKind::NotFound => None,
        Err(_) => Some(Config::default()),
    }
}

fn environment_value<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
    environment.split(|byte| *byte == 0).find_map(|entry| {
        let (key, value) = core::str::from_utf8(entry).ok()?.split_once('=')?;
        (key == name).then_some(value)
    })
}

async fn state(configured: Option<String>) -> Result<String> {
    if let Some(path) = configured.filter(|path| !path.is_empty()) {
        return Ok(path);
    }
    let environment = sysfs::environment().await?;
    let value = |name| environment_value(&environment, name);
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

#[derive(Serialize)]
struct DiscoverAnswer {
    graph: polylogy_graph::Graph,
    report: discover::Report,
}

/// `discover`: the topology fragment of this machine, joined with the parts
/// the request or the config names (`kubernetes`, `paths`, `network`).
#[export(namespace = "polylogy-probe", name = "discover")]
pub async fn discover() -> Result<()> {
    let request = request().await?;
    let observation = discover::observe().await?;
    let parts = request.discover.clone().unwrap_or_default();
    if parts.is_empty() {
        return write_stdout(&fragment::build(&observation)).await;
    }
    let names = |part: &str| parts.iter().any(|name| name == part);
    let state = state(request.state).await?;
    let dirs = match request.tool_dirs {
        Some(dirs) => dirs,
        None => tool::default_dirs().await,
    };
    let reach = discover::Reach {
        tools: tool::Tools {
            dirs,
            scratch: sysfs::join(&state, "proc"),
            poll_ms: 20,
        },
        kubernetes: names("kubernetes")
            .then(|| request.kubernetes.clone().unwrap_or_default()),
        paths: names("paths")
            .then(|| request.paths.clone().unwrap_or_default()),
        #[cfg(feature = "snmp")]
        network: names("network")
            .then(|| request.snmp.clone().unwrap_or_default()),
    };
    let (graph, report) = discover::reach(&observation, &reach).await;
    if request.report {
        write_stdout(&DiscoverAnswer { graph, report }).await
    } else {
        write_stdout(&graph).await
    }
}

/// `observe`: the raw observation the fragment comes from.
#[export(namespace = "polylogy-probe", name = "observe")]
pub async fn observe() -> Result<()> {
    request().await?;
    write_stdout(&discover::observe().await?).await
}

#[derive(Serialize)]
struct StatusAnswer {
    status: availability::Status,
    graph: polylogy_graph::Graph,
}

/// `status`: the availability of every function, and the fragment carrying
/// it.
#[export(namespace = "polylogy-probe", name = "status")]
pub async fn status() -> Result<()> {
    let request = request().await?;
    let state = state(request.state).await?;
    let mut classes = availability::classes(&state).await;
    for class in request.classes {
        if !classes.iter().any(|known| known.name == class.name) {
            classes.push(class);
        }
    }
    let leases = availability::leases(&state).await;
    let observation = discover::observe().await?;
    let mut graph = fragment::build(&observation);
    let open_probe = request.open_probe.unwrap_or(true);
    let status = availability::status(
        &observation,
        &classes,
        &leases,
        open_probe,
        &mut graph,
    )
    .await;
    write_stdout(&StatusAnswer { status, graph }).await
}

#[cfg(feature = "snmp")]
#[derive(Serialize)]
struct NetworkAnswer {
    crawl: crate::snmp::crawl::Crawl,
    graph: polylogy_graph::Graph,
}

/// `network`: the SNMP crawl from this machine and its graph fragment.
#[cfg(feature = "snmp")]
#[export(namespace = "polylogy-probe", name = "network")]
pub async fn network() -> Result<()> {
    let request = request().await?;
    let config = request.snmp.unwrap_or_default();
    let machine = crate::system::machine().await.machine_id;
    let local = crate::net::discover().await;
    let crawl = crate::snmp::crawl::crawl(&config, &local).await;
    let graph = crate::snmp::join::build(&crawl, &machine, &local);
    write_stdout(&NetworkAnswer { crawl, graph }).await
}
