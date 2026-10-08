//! Works over the model: each reads one JSON request from standard input
//! and answers JSON on standard output.

use alloc::{string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, error::bail, export, result::Result};

use crate::{
    class::AcceleratorClass,
    consts::works::CHUNK,
    graph::{DomainNode, Graph, Summary, View},
    lease::{Demand, Placement},
    model::{
        Calibration, Candidate, KRange, Offload, OffloadEstimate, k_range,
        offload_efficiency, place, rank,
    },
    path::Path,
    plan::{Plan, PlanDemand, Table, TableCosts, plan},
    render::Format,
};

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
        let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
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

/// `graph-merge`: a JSON array of fragments in, the merged graph out.
#[export(namespace = "polylogy", name = "graph-merge")]
pub async fn graph_merge() -> Result<()> {
    let fragments: Vec<Graph> = ::serde_json::from_slice(&read_stdin().await?)?;
    let mut graph = Graph::default();
    for fragment in fragments {
        graph.merge(fragment);
    }
    graph.resolve_routers();
    graph.join_vms();
    graph.confirm_routes();
    graph.normalize();
    write_stdout(&graph).await
}

#[derive(Deserialize)]
struct PlaceRequest {
    graph: Graph,
    class: AcceleratorClass,
    demand: Demand,
    #[serde(default)]
    calibration: Calibration,
    /// Card counts to rank besides the granted one.
    #[serde(default)]
    ks: Vec<u32>,
    /// Offload calls to estimate against every card of the class.
    #[serde(default)]
    offload: Option<Offload>,
}

#[derive(Serialize)]
struct Ranking {
    k: u32,
    candidates: Vec<Candidate>,
}

#[derive(Serialize)]
struct PlaceAnswer<'g> {
    summary: Summary,
    free: Vec<&'g str>,
    held: Vec<&'g str>,
    range: KRange,
    placement: Option<Placement>,
    failure: Option<String>,
    rankings: Vec<Ranking>,
    offload: Vec<OffloadEstimate>,
    domain: Vec<DomainNode<'g>>,
}

/// `graph-place`: `{graph, class, demand, calibration?, ks?, offload?}` in;
/// the k range, the placement, the rankings per k, the offload efficiency
/// per card and the domain tree out.
#[export(namespace = "polylogy", name = "graph-place")]
pub async fn graph_place() -> Result<()> {
    let mut request: PlaceRequest =
        ::serde_json::from_slice(&read_stdin().await?)?;
    request
        .graph
        .classify(core::slice::from_ref(&request.class));
    request.graph.derive_acs(request.demand.translated);
    request.graph.normalize();
    let PlaceRequest {
        graph,
        class,
        demand,
        calibration,
        ks,
        offload,
    } = request;

    let view = View::new(&graph);
    let mut free = Vec::new();
    let mut held = Vec::new();
    for (vertex, open) in view.accelerators(&class) {
        if open {
            free.push(vertex.id.as_str());
        } else {
            held.push(vertex.id.as_str());
        }
    }
    let range = k_range(
        &demand,
        &class,
        u32::try_from(free.len()).unwrap_or(u32::MAX),
    );
    let (placement, failure) =
        match place(&graph, &class, &demand, &calibration) {
            Ok(placement) => (Some(placement), None),
            Err(error) => (None, Some(alloc::format!("{error}"))),
        };
    let keep = demand.candidates.map_or(usize::MAX, |count| {
        usize::try_from(count).unwrap_or(usize::MAX)
    });
    let rankings = ks
        .iter()
        .map(|&k| {
            let mut candidates = rank(
                &view,
                &free,
                usize::try_from(k).unwrap_or(usize::MAX),
                &demand,
                &calibration,
            );
            candidates.truncate(keep);
            Ranking { k, candidates }
        })
        .collect();
    let offload = offload
        .map(|offload| {
            free.iter()
                .chain(held.iter())
                .filter_map(|device| {
                    offload_efficiency(
                        &view,
                        &calibration,
                        device,
                        demand.host_numa,
                        &offload,
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let domain = view
        .roots()
        .into_iter()
        .filter_map(|root| view.domain_tree(root))
        .filter(|node| !node.children.is_empty())
        .collect();
    write_stdout(&PlaceAnswer {
        summary: graph.summary(),
        free,
        held,
        range,
        placement,
        failure,
        rankings,
        offload,
        domain,
    })
    .await
}

#[derive(Deserialize)]
struct PlanRequest {
    graph: Graph,
    classes: Vec<AcceleratorClass>,
    #[serde(default)]
    calibration: Calibration,
    demand: PlanDemand,
    costs: Table,
}

#[derive(Serialize)]
struct PlanAnswer {
    summary: Summary,
    plan: Plan,
}

/// `graph-plan`: `{graph, classes, calibration?, demand, costs}` in, where
/// `costs` is a table of per-call seconds per task and shape; the plan
/// (groups in ring order with their forms, task assignments, transfers and
/// the alternatives weighed) out.
#[export(namespace = "polylogy", name = "graph-plan")]
pub async fn graph_plan() -> Result<()> {
    let mut request: PlanRequest =
        ::serde_json::from_slice(&read_stdin().await?)?;
    request.graph.classify(&request.classes);
    request.graph.derive_acs(request.demand.translated);
    request.graph.normalize();
    let view = View::new(&request.graph);
    let costs = TableCosts {
        table: &request.costs,
        classes: &request.classes,
    };
    let plan = plan(
        &view,
        &request.calibration,
        &request.classes,
        &request.demand,
        &costs,
    );
    write_stdout(&PlanAnswer {
        summary: request.graph.summary(),
        plan,
    })
    .await
}

/// `graph-domain`: a graph in, the domain tree as indented text out.
#[export(namespace = "polylogy", name = "graph-domain")]
pub async fn graph_domain() -> Result<()> {
    let graph: Graph = ::serde_json::from_slice(&read_stdin().await?)?;
    let view = View::new(&graph);
    let mut text = String::new();
    for root in view.roots() {
        if let Some(tree) = view.domain_tree(root)
            && !tree.children.is_empty()
        {
            text.push_str(&tree.text());
        }
    }
    write_stdout(&text).await
}

#[derive(Deserialize)]
struct PathRequest {
    graph: Graph,
    from: String,
    to: String,
}

#[derive(Serialize)]
struct PathAnswer {
    path: Option<Path>,
    text: String,
}

/// `graph-path`: `{graph, from, to}` in (ids or selectors); the hops with
/// their lines out, plus the path as text.
#[export(namespace = "polylogy", name = "graph-path")]
pub async fn graph_path() -> Result<()> {
    let request: PathRequest = ::serde_json::from_slice(&read_stdin().await?)?;
    let view = View::new(&request.graph);
    let path = view.path(&request.from, &request.to);
    let text = path.as_ref().map(Path::text).unwrap_or_default();
    write_stdout(&PathAnswer { path, text }).await
}

#[derive(Deserialize)]
struct RenderRequest {
    graph: Graph,
    #[serde(default)]
    format: Format,
}

/// `graph-render`: `{graph, format?}` in; the graph as Graphviz text
/// (`dot`, the default), JSON or the domain trees out, as one JSON string.
#[export(namespace = "polylogy", name = "graph-render")]
pub async fn graph_render() -> Result<()> {
    let mut request: RenderRequest =
        ::serde_json::from_slice(&read_stdin().await?)?;
    request.graph.confirm_routes();
    write_stdout(&request.graph.render(request.format)).await
}
