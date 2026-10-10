//! The routes of the gateway: the node API under `/polylogy/v1` and the
//! Kubernetes API under `/api`, `/apis`, `/version`, `/healthz`, `/livez`,
//! `/readyz` and `/openapi`, which polylogy-kube answers.
//!
//! | Method | Path | Answer |
//! |---|---|---|
//! | GET | `/polylogy/v1` | this node: machine, host name, state, peers, classes |
//! | GET | `/polylogy/v1/graph?scope=&network=` | the graph |
//! | GET | `/polylogy/v1/cluster?network=` | the cluster graph with the peer of each machine |
//! | GET | `/polylogy/v1/devices?scope=` | availability per machine |
//! | POST | `/polylogy/v1/place` | the placement of a demand |
//! | GET, POST | `/polylogy/v1/leases` | the leases; a new lease |
//! | GET, DELETE | `/polylogy/v1/leases/<id>` | one lease; its release |
//! | POST | `/polylogy/v1/leases/<id>/renew`, `/release` | renewal; release |
//! | POST, DELETE | `/polylogy/v1/leases/<id>/vm` | the VM of a lease |
//! | POST | `/polylogy/v1/actions` | actions applied in order |
//! | GET, POST | `/polylogy/v1/works` | the launches; a new launch |
//! | DELETE | `/polylogy/v1/works/<name>` | the stop of a launch |
//! | GET, POST | `/polylogy/v1/calibration` | the calibration; new samples |
//! | GET | `/polylogy/v1/namespace?format=` | the namespace as `dot`, `json` or `text` |
//! | GET | `/polylogy/v1/path?from=&to=` | the way between two vertices, hop by hop with its line |
//! | POST | `/polylogy/v1/claims` | a claim on the namespace; its lease releases through `leases/<id>` |
//! | GET | `/polylogy/v1/agent/view?node=` | the objects a node agent acts on |
//! | POST | `/polylogy/v1/agent/sync` | what a node agent reports |

use alloc::{borrow::ToOwned, string::String, vec::Vec};

use polylogy_control::Action;
use polylogy_graph::{Demand, Format};
use polylogy_kube::api::Query;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use wasm_direct_core::{error::ErrorKind, result::Result as CoreResult};
use wasm_direct_http::{HttpHandle, HttpMethod, HttpResponse};

pub use crate::consts::api::PREFIX;
use crate::{
    Fault, Namespace, Result, agent,
    node::{
        CalibrateRequest, GraphQuery, LeaseRequest, Node, PlaceRequest, Scope,
        VmRequest, WorkRequest,
    },
};

/// A claim through the node API: the demand and the holder name; the lease
/// holds for its TTL between renewals.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default)]
struct ClaimRequest {
    demand: Demand,
    holder: Option<String>,
}

/// The HTTP status a failure answers; [`kind_of`] reads the other way.
fn status_of(fault: &Fault) -> u16 {
    match fault.kind() {
        ErrorKind::NotFound => 404,
        ErrorKind::InvalidInput | ErrorKind::InvalidData => 400,
        ErrorKind::ResourceBusy | ErrorKind::AlreadyExists => 409,
        ErrorKind::PermissionDenied => 403,
        ErrorKind::Unsupported => 405,
        _ => 500,
    }
}

/// The failure kind an HTTP status answers.
pub(crate) const fn kind_of(status: u16) -> ErrorKind {
    match status {
        400 | 422 => ErrorKind::InvalidInput,
        403 => ErrorKind::PermissionDenied,
        404 => ErrorKind::NotFound,
        409 => ErrorKind::ResourceBusy,
        _ => ErrorKind::Other,
    }
}

fn scope(query: &Query) -> Scope {
    match query.get("scope") {
        Some("local") => Scope::Local,
        _ => Scope::Cluster,
    }
}

/// Whether a read opens VFIO group devices (`openProbe=1`).
fn open_probe(query: &Query) -> bool {
    query.flag("openProbe")
}

fn parse<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    Ok(::serde_json::from_slice(body)?)
}

fn to<T: serde::Serialize>(value: T) -> Result<Value> {
    Ok(::serde_json::to_value(value)?)
}

fn unsupported(method: HttpMethod, path: &str) -> Fault {
    Fault::new(ErrorKind::Unsupported, alloc::format!("{method} {path}"))
}

/// Answers one node API request with its status code and JSON body.
pub async fn node_api(
    method: HttpMethod,
    path: &str,
    query: &Query,
    body: &[u8],
) -> (u16, Value) {
    let answer = async {
        let node = Node::load().await?;
        let rest = path.strip_prefix(PREFIX).unwrap_or(path).trim_matches('/');
        let segments: Vec<&str> = rest
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        match (method, segments.as_slice()) {
            (HttpMethod::GET, []) => node.identity().await,
            (HttpMethod::GET, ["graph"]) => {
                let graph_query = GraphQuery {
                    scope: scope(query),
                    network: query.flag("network"),
                    open_probe: open_probe(query),
                };
                to(node.cluster(&graph_query).await?.graph)
            }
            (HttpMethod::GET, ["cluster"]) => {
                let graph_query = GraphQuery {
                    scope: Scope::Cluster,
                    network: query.flag("network"),
                    open_probe: open_probe(query),
                };
                to(node.cluster(&graph_query).await?)
            }
            (HttpMethod::GET, ["devices"]) => {
                to(node.devices(scope(query), open_probe(query)).await?)
            }
            (HttpMethod::POST, ["place"]) => {
                to(node.place(&parse::<PlaceRequest>(body)?).await?)
            }
            (HttpMethod::GET, ["leases"]) => to(node.leases().await?),
            (HttpMethod::POST, ["leases"]) => {
                node.lease(&parse::<LeaseRequest>(body)?).await
            }
            (HttpMethod::GET, ["leases", id]) => {
                to(node.ledger().lease(id).await?)
            }
            (HttpMethod::DELETE, ["leases", id])
            | (HttpMethod::POST, ["leases", id, "release"]) => {
                to(node.release(id).await?)
            }
            (HttpMethod::POST, ["leases", id, "renew"]) => {
                let ttl =
                    parse::<Value>(body)?.get("ttlMs").and_then(Value::as_u64);
                to(node.renew(id, ttl).await?)
            }
            (HttpMethod::POST, ["leases", id, "vm"]) => {
                node.vm(&VmRequest {
                    lease: (*id).to_owned(),
                    spec: parse(body)?,
                    stop: false,
                })
                .await
            }
            (HttpMethod::DELETE, ["leases", id, "vm"])
            | (HttpMethod::POST, ["leases", id, "vm", "stop"]) => {
                node.vm(&VmRequest {
                    lease: (*id).to_owned(),
                    spec: None,
                    stop: true,
                })
                .await
            }
            (HttpMethod::POST, ["actions"]) => {
                let actions: Vec<Action> =
                    match ::serde_json::from_slice::<Value>(body)? {
                        Value::Object(mut object) => ::serde_json::from_value(
                            object
                                .remove("actions")
                                .unwrap_or(Value::Array(Vec::new())),
                        )?,
                        other => ::serde_json::from_value(other)?,
                    };
                to(node.act(&actions).await?)
            }
            (HttpMethod::GET, ["works"]) => to(node.works().await?),
            (HttpMethod::POST, ["works"]) => {
                node.launch(&::serde_json::from_slice::<WorkRequest>(body)?)
                    .await
            }
            (HttpMethod::DELETE, ["works", name])
            | (HttpMethod::POST, ["works", name, "stop"]) => {
                node.stop(name).await
            }
            (HttpMethod::GET, ["calibration"]) => {
                to(node.calibration().await?)
            }
            (HttpMethod::GET, ["classes"]) => to(node.classes().await),
            (HttpMethod::POST, ["calibration"]) => {
                node.calibrate(&parse::<CalibrateRequest>(body)?).await
            }
            (HttpMethod::GET, ["namespace"]) => {
                let format = match query.get("format") {
                    Some("json") => Format::Json,
                    Some("text") => Format::Text,
                    _ => Format::Dot,
                };
                let namespace = Namespace::over(node).await?;
                Ok(json!({
                    "format": format,
                    "text": namespace.render(format),
                }))
            }
            (HttpMethod::GET, ["path"]) => {
                let namespace = Namespace::over(node).await?;
                let path = namespace.path(
                    query.get("from").unwrap_or_default(),
                    query.get("to").unwrap_or_default(),
                )?;
                Ok(crate::io::path_answer(&path))
            }
            (HttpMethod::POST, ["claims"]) => {
                let request = parse::<ClaimRequest>(body)?;
                let holder = request
                    .holder
                    .unwrap_or_else(|| "polylogy gateway client".to_owned());
                let namespace = Namespace::over(node).await?;
                let claim =
                    namespace.claim_for(request.demand, holder, None).await?;
                let devices = claim.devices().to_vec();
                Ok(json!({ "devices": devices, "lease": claim.into_lease() }))
            }
            (HttpMethod::GET, ["agent", "view"]) => {
                let name = query.get("node").unwrap_or_default();
                to(agent::view(&node.settings, name).await?)
            }
            (HttpMethod::POST, ["agent", "sync"]) => to(agent::apply(
                &node.settings,
                &::serde_json::from_slice(body)?,
            )
            .await?),
            _ => Err(unsupported(method, path)),
        }
    }
    .await;
    match answer {
        Ok(value) => (200, value),
        Err(fault) => (
            status_of(&fault),
            json!({ "error": crate::io::error(&fault) }),
        ),
    }
}

/// Serves one request of either API.
pub async fn serve(mut handle: HttpHandle) -> CoreResult<HttpResponse> {
    let path: String = handle.path().to_owned();
    if polylogy_kube::owns(&path) {
        let settings = crate::settings::Settings::load().await?;
        return polylogy_kube::serve(handle, &settings.kube).await;
    }
    let method = *handle.method();
    let query = Query::parse(handle.query_str().unwrap_or_default());
    let body: Vec<u8> = match method {
        HttpMethod::POST
        | HttpMethod::PUT
        | HttpMethod::PATCH
        | HttpMethod::DELETE => handle.body().await?,
        _ => Vec::new(),
    };
    let node_path = path
        .strip_prefix(PREFIX)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    let (code, value) = if node_path {
        node_api(method, &path, &query, &body).await
    } else {
        (
            404,
            json!({ "error": { "kind": "NotFound", "message": path } }),
        )
    };
    let bytes = ::serde_json::to_vec(&value).map_err(Fault::from)?;
    let mut response = handle.response(code).await?;
    response.append_header("Content-Type", "application/json");
    response.append_header("Cache-Control", "no-cache, private");
    response.body(bytes).await
}
