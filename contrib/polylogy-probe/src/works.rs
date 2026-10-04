//! The probe works. Each reads one optional JSON request from standard
//! input, falls back to `/etc/polylogy/config.json` for what the request
//! leaves out, and answers JSON on standard output.

use alloc::{string::String, vec::Vec};

use polylogy_graph::AcceleratorClass;
use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, error::bail, export, result::Result};

use crate::{discover, fragment, status as availability, sysfs};

const CONFIG: &str = "/etc/polylogy/config.json";
const STATE: &str = "/run/polylogy";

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
}

/// The keys of the polylogy configuration the probe reads.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct Config {
    state: Option<String>,
    #[cfg(feature = "snmp")]
    snmp: Option<crate::snmp::crawl::Config>,
}

async fn read_stdin() -> Result<Vec<u8>> {
    sysfs::read_fd(0).await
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
    let config: Config = match sysfs::read_bytes(CONFIG).await {
        Ok(bytes) => ::serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => Config::default(),
    };
    if request.state.is_none() {
        request.state = config.state;
    }
    #[cfg(feature = "snmp")]
    if request.snmp.is_none() {
        request.snmp = config.snmp;
    }
    Ok(request)
}

/// `discover`: the topology fragment of this machine.
#[export(namespace = "polylogy-probe", name = "discover")]
pub async fn discover() -> Result<()> {
    let _ = request().await?;
    let observation = discover::observe().await?;
    write_stdout(&fragment::build(&observation)).await
}

/// `observe`: the raw observation the fragment comes from.
#[export(namespace = "polylogy-probe", name = "observe")]
pub async fn observe() -> Result<()> {
    let _ = request().await?;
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
    let state = request.state.unwrap_or_else(|| String::from(STATE));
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
    let status =
        availability::status(&observation, &classes, &leases, open_probe, &mut graph).await;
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
