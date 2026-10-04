//! The resource registry: every kind the API serves, from the built-in table
//! and from the CustomResourceDefinitions in the store.
//!
//! One [`Resource`] row drives discovery, OpenAPI, the REST paths, the
//! storage key, the Table columns of a custom resource and the strategic
//! merge keys.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde_json::Value;

use crate::{json, store::Store};

/// One additional printer column of a custom resource.
#[derive(Clone, Debug)]
pub struct Column {
    pub name: String,
    pub kind: String,
    pub format: String,
    pub description: String,
    pub priority: i64,
    /// The field path the cells read (`.spec.replicas` as `[spec, replicas]`).
    pub path: Vec<String>,
}

/// One resource of one group version.
#[derive(Clone, Debug)]
pub struct Resource {
    pub group: String,
    pub version: String,
    pub kind: String,
    pub plural: String,
    pub singular: String,
    pub namespaced: bool,
    pub short_names: Vec<String>,
    pub categories: Vec<String>,
    pub subresources: Vec<String>,
    /// Whether the resource only takes `create` (`bindings`).
    pub create_only: bool,
    /// Columns a CustomResourceDefinition declares.
    pub columns: Vec<Column>,
    /// Whether the resource comes from a CustomResourceDefinition.
    pub custom: bool,
}

impl Resource {
    /// `v1` or `group/version`.
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }

    /// The storage name: the plural, qualified by the group.
    pub fn storage(&self) -> String {
        if self.group.is_empty() {
            self.plural.clone()
        } else {
            format!("{}.{}", self.plural, self.group)
        }
    }

    /// The kind of a list of this resource.
    pub fn list_kind(&self) -> String {
        format!("{}List", self.kind)
    }

    /// The REST path of the collection in one namespace (or cluster-wide).
    pub fn path(&self, namespace: Option<&str>) -> String {
        let root = if self.group.is_empty() {
            format!("/api/{}", self.version)
        } else {
            format!("/apis/{}/{}", self.group, self.version)
        };
        match namespace {
            Some(namespace) if self.namespaced => {
                format!("{root}/namespaces/{namespace}/{}", self.plural)
            }
            _ => format!("{root}/{}", self.plural),
        }
    }

    /// The verbs of the resource itself.
    pub fn verbs(&self) -> Vec<&'static str> {
        if self.create_only {
            vec!["create"]
        } else {
            vec![
                "create",
                "delete",
                "deletecollection",
                "get",
                "list",
                "patch",
                "update",
                "watch",
            ]
        }
    }

    /// Whether the resource has a subresource.
    pub fn has(&self, subresource: &str) -> bool {
        self.subresources.iter().any(|known| known == subresource)
    }
}

/// The verbs and the response kind of one subresource.
pub fn subresource(sub: &str) -> (&'static [&'static str], Option<(&'static str, &'static str, &'static str)>) {
    match sub {
        "status" => (&["get", "patch", "update"], None),
        "scale" => (&["get", "patch", "update"], Some(("autoscaling", "v1", "Scale"))),
        "binding" => (&["create"], Some(("", "v1", "Binding"))),
        "eviction" => (&["create"], Some(("policy", "v1", "Eviction"))),
        "log" => (&["get"], Some(("", "v1", "Pod"))),
        "finalize" => (&["update"], None),
        _ => (&["create", "get"], None),
    }
}

/// One row of the built-in table.
struct Builtin {
    group: &'static str,
    version: &'static str,
    kind: &'static str,
    plural: &'static str,
    namespaced: bool,
    short: &'static [&'static str],
    categories: &'static [&'static str],
    sub: &'static [&'static str],
}

#[expect(
    clippy::too_many_arguments,
    reason = "one row of the built-in table names every column of the row"
)]
const fn row(
    group: &'static str,
    version: &'static str,
    kind: &'static str,
    plural: &'static str,
    namespaced: bool,
    short: &'static [&'static str],
    categories: &'static [&'static str],
    sub: &'static [&'static str],
) -> Builtin {
    Builtin {
        group,
        version,
        kind,
        plural,
        namespaced,
        short,
        categories,
        sub,
    }
}

const ALL: &[&str] = &["all"];
const POLYLOGY: &[&str] = &["polylogy"];
const STATUS: &[&str] = &["status"];
const SCALE: &[&str] = &["scale", "status"];
const NONE: &[&str] = &[];

const BUILTINS: &[Builtin] = &[
    row("", "v1", "Binding", "bindings", true, NONE, NONE, NONE),
    row("", "v1", "ConfigMap", "configmaps", true, &["cm"], NONE, NONE),
    row("", "v1", "Endpoints", "endpoints", true, &["ep"], NONE, NONE),
    row("", "v1", "Event", "events", true, &["ev"], NONE, NONE),
    row("", "v1", "LimitRange", "limitranges", true, &["limits"], NONE, NONE),
    row("", "v1", "Namespace", "namespaces", false, &["ns"], NONE, &["finalize", "status"]),
    row("", "v1", "Node", "nodes", false, &["no"], NONE, STATUS),
    row("", "v1", "PersistentVolumeClaim", "persistentvolumeclaims", true, &["pvc"], NONE, STATUS),
    row("", "v1", "PersistentVolume", "persistentvolumes", false, &["pv"], NONE, STATUS),
    row(
        "", "v1", "Pod", "pods", true, &["po"], ALL,
        &["attach", "binding", "eviction", "exec", "log", "portforward", "status"],
    ),
    row("", "v1", "PodTemplate", "podtemplates", true, NONE, NONE, NONE),
    row("", "v1", "ReplicationController", "replicationcontrollers", true, &["rc"], ALL, SCALE),
    row("", "v1", "ResourceQuota", "resourcequotas", true, &["quota"], NONE, STATUS),
    row("", "v1", "Secret", "secrets", true, NONE, NONE, NONE),
    row("", "v1", "ServiceAccount", "serviceaccounts", true, &["sa"], NONE, NONE),
    row("", "v1", "Service", "services", true, &["svc"], ALL, STATUS),
    row("apiextensions.k8s.io", "v1", "CustomResourceDefinition", "customresourcedefinitions", false, &["crd", "crds"], NONE, STATUS),
    row("apps", "v1", "ControllerRevision", "controllerrevisions", true, NONE, NONE, NONE),
    row("authorization.k8s.io", "v1", "SelfSubjectAccessReview", "selfsubjectaccessreviews", false, NONE, NONE, NONE),
    row("authorization.k8s.io", "v1", "SelfSubjectRulesReview", "selfsubjectrulesreviews", false, NONE, NONE, NONE),
    row("autoscaling", "v2", "HorizontalPodAutoscaler", "horizontalpodautoscalers", true, &["hpa"], ALL, STATUS),
    row("apps", "v1", "DaemonSet", "daemonsets", true, &["ds"], ALL, STATUS),
    row("apps", "v1", "Deployment", "deployments", true, &["deploy"], ALL, SCALE),
    row("apps", "v1", "ReplicaSet", "replicasets", true, &["rs"], ALL, SCALE),
    row("apps", "v1", "StatefulSet", "statefulsets", true, &["sts"], ALL, SCALE),
    row("batch", "v1", "CronJob", "cronjobs", true, &["cj"], ALL, STATUS),
    row("batch", "v1", "Job", "jobs", true, NONE, ALL, STATUS),
    row("coordination.k8s.io", "v1", "Lease", "leases", true, NONE, NONE, NONE),
    row("discovery.k8s.io", "v1", "EndpointSlice", "endpointslices", true, NONE, NONE, NONE),
    row("networking.k8s.io", "v1", "Ingress", "ingresses", true, &["ing"], NONE, STATUS),
    row("networking.k8s.io", "v1", "IngressClass", "ingressclasses", false, NONE, NONE, NONE),
    row("networking.k8s.io", "v1", "NetworkPolicy", "networkpolicies", true, &["netpol"], NONE, NONE),
    row("node.k8s.io", "v1", "RuntimeClass", "runtimeclasses", false, NONE, NONE, NONE),
    row("policy", "v1", "PodDisruptionBudget", "poddisruptionbudgets", true, &["pdb"], NONE, STATUS),
    row("polylogy.io", "v1", "AcceleratorClass", "acceleratorclasses", false, &["acc"], POLYLOGY, NONE),
    row("polylogy.io", "v1", "DeviceLease", "deviceleases", true, &["dl"], POLYLOGY, STATUS),
    row("polylogy.io", "v1", "NetworkScope", "networkscopes", false, &["netscope"], POLYLOGY, NONE),
    row("polylogy.io", "v1", "Topology", "topologies", false, &["topo"], POLYLOGY, STATUS),
    row("rbac.authorization.k8s.io", "v1", "ClusterRoleBinding", "clusterrolebindings", false, NONE, NONE, NONE),
    row("rbac.authorization.k8s.io", "v1", "ClusterRole", "clusterroles", false, NONE, NONE, NONE),
    row("rbac.authorization.k8s.io", "v1", "RoleBinding", "rolebindings", true, NONE, NONE, NONE),
    row("rbac.authorization.k8s.io", "v1", "Role", "roles", true, NONE, NONE, NONE),
    row("scheduling.k8s.io", "v1", "PriorityClass", "priorityclasses", false, &["pc"], NONE, NONE),
    row("storage.k8s.io", "v1", "CSIDriver", "csidrivers", false, NONE, NONE, NONE),
    row("storage.k8s.io", "v1", "CSINode", "csinodes", false, NONE, NONE, NONE),
    row("storage.k8s.io", "v1", "StorageClass", "storageclasses", false, &["sc"], NONE, NONE),
    row("storage.k8s.io", "v1", "VolumeAttachment", "volumeattachments", false, NONE, NONE, STATUS),
];

/// The order groups appear in discovery: the core group first, then the
/// named groups in the order Kubernetes lists them, then the rest.
const GROUP_ORDER: &[&str] = &[
    "",
    "apps",
    "authorization.k8s.io",
    "autoscaling",
    "batch",
    "networking.k8s.io",
    "policy",
    "rbac.authorization.k8s.io",
    "storage.k8s.io",
    "apiextensions.k8s.io",
    "scheduling.k8s.io",
    "coordination.k8s.io",
    "node.k8s.io",
    "discovery.k8s.io",
    "polylogy.io",
];

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// Every resource the API serves.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    pub resources: Vec<Resource>,
}

impl Registry {
    /// The built-in resources.
    pub fn builtin() -> Self {
        let resources = BUILTINS
            .iter()
            .map(|row| Resource {
                group: row.group.to_owned(),
                version: row.version.to_owned(),
                kind: row.kind.to_owned(),
                plural: row.plural.to_owned(),
                singular: row.kind.to_ascii_lowercase(),
                namespaced: row.namespaced,
                short_names: strings(row.short),
                categories: strings(row.categories),
                subresources: strings(row.sub),
                create_only: row.plural == "bindings" || row.group == "authorization.k8s.io",
                columns: Vec::new(),
                custom: false,
            })
            .collect();
        Self { resources }
    }

    /// The built-in resources plus every established custom resource.
    pub fn of(store: &Store) -> Self {
        let mut registry = Self::builtin();
        for (_, crd) in store.range("customresourcedefinitions.apiextensions.k8s.io", None) {
            if json::deleting(crd) {
                continue;
            }
            registry.add_crd(crd);
        }
        registry
    }

    /// Adds the served versions of one CustomResourceDefinition.
    pub fn add_crd(&mut self, crd: &Value) {
        let group = json::text(crd, &["spec", "group"]);
        let names = json::at(crd, &["spec", "names"]);
        let kind = names.map(|n| json::text(n, &["kind"])).unwrap_or_default();
        let plural = names.map(|n| json::text(n, &["plural"])).unwrap_or_default();
        if group.is_empty() || kind.is_empty() || plural.is_empty() {
            return;
        }
        let singular = names
            .and_then(|n| json::str_at(n, &["singular"]))
            .map_or_else(|| kind.to_ascii_lowercase(), ToString::to_string);
        let short_names: Vec<String> = names
            .map(|n| json::list(n, &["shortNames"]))
            .unwrap_or_default()
            .iter()
            .filter_map(|item| item.as_str().map(ToString::to_string))
            .collect();
        let categories: Vec<String> = names
            .map(|n| json::list(n, &["categories"]))
            .unwrap_or_default()
            .iter()
            .filter_map(|item| item.as_str().map(ToString::to_string))
            .collect();
        let namespaced = json::text(crd, &["spec", "scope"]) != "Cluster";
        for version in json::list(crd, &["spec", "versions"]) {
            if json::bool_at(version, &["served"]) == Some(false) {
                continue;
            }
            let name = json::text(version, &["name"]);
            if name.is_empty() {
                continue;
            }
            let mut subresources = Vec::new();
            if json::at(version, &["subresources", "status"]).is_some() {
                subresources.push(String::from("status"));
            }
            if json::at(version, &["subresources", "scale"]).is_some() {
                subresources.push(String::from("scale"));
            }
            let columns = json::list(version, &["additionalPrinterColumns"])
                .iter()
                .map(|column| Column {
                    name: json::text(column, &["name"]).to_owned(),
                    kind: json::str_at(column, &["type"]).unwrap_or("string").to_owned(),
                    format: json::text(column, &["format"]).to_owned(),
                    description: json::text(column, &["description"]).to_owned(),
                    priority: json::int_at(column, &["priority"]).unwrap_or(0),
                    path: field_path(json::text(column, &["jsonPath"])),
                })
                .collect();
            self.resources.retain(|known| {
                !(known.group == group && known.version == name && known.plural == plural)
            });
            self.resources.push(Resource {
                group: group.to_owned(),
                version: name.to_owned(),
                kind: kind.to_owned(),
                plural: plural.to_owned(),
                singular: singular.clone(),
                namespaced,
                short_names: short_names.clone(),
                categories: categories.clone(),
                subresources,
                create_only: false,
                columns,
                custom: true,
            });
        }
    }

    /// The resource `plural` of `group/version`.
    pub fn find(&self, group: &str, version: &str, plural: &str) -> Option<&Resource> {
        self.resources.iter().find(|resource| {
            resource.group == group && resource.version == version && resource.plural == plural
        })
    }

    /// The resource of a kind in a group, at any served version.
    pub fn by_kind(&self, group: &str, kind: &str) -> Option<&Resource> {
        self.resources
            .iter()
            .find(|resource| resource.group == group && resource.kind == kind)
    }

    /// The resource an `apiVersion` and a `kind` name.
    pub fn by_api_version(&self, api_version: &str, kind: &str) -> Option<&Resource> {
        let (group, version) = split_api_version(api_version);
        self.resources.iter().find(|resource| {
            resource.group == group && resource.version == version && resource.kind == kind
        })
    }

    /// The groups with their versions, in discovery order.
    pub fn groups(&self) -> Vec<(String, Vec<String>)> {
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for resource in &self.resources {
            match groups.iter_mut().find(|(group, _)| *group == resource.group) {
                Some((_, versions)) => {
                    if !versions.contains(&resource.version) {
                        versions.push(resource.version.clone());
                    }
                }
                None => groups.push((resource.group.clone(), vec![resource.version.clone()])),
            }
        }
        for (_, versions) in &mut groups {
            versions.sort_by_key(|version| core::cmp::Reverse(version_rank(version)));
        }
        groups.sort_by(|(a, _), (b, _)| group_rank(a).cmp(&group_rank(b)).then_with(|| a.cmp(b)));
        groups
    }

    /// The resources of one group version, in name order.
    pub fn of_group_version(&self, group: &str, version: &str) -> Vec<&Resource> {
        let mut resources: Vec<&Resource> = self
            .resources
            .iter()
            .filter(|resource| resource.group == group && resource.version == version)
            .collect();
        resources.sort_by(|a, b| a.plural.cmp(&b.plural));
        resources
    }
}

fn group_rank(group: &str) -> usize {
    GROUP_ORDER
        .iter()
        .position(|known| *known == group)
        .unwrap_or(GROUP_ORDER.len())
}

/// The Kubernetes version priority: GA above beta above alpha, higher
/// numbers first.
pub fn version_rank(version: &str) -> (u8, u32, u32) {
    let Some(rest) = version.strip_prefix('v') else {
        return (0, 0, 0);
    };
    let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let major: u32 = rest[..digits].parse().unwrap_or(0);
    let tail = &rest[digits..];
    if tail.is_empty() {
        return (3, major, 0);
    }
    let (level, minor) = if let Some(minor) = tail.strip_prefix("beta") {
        (2, minor)
    } else if let Some(minor) = tail.strip_prefix("alpha") {
        (1, minor)
    } else {
        return (0, 0, 0);
    };
    (level, major, minor.parse().unwrap_or(0))
}

/// `group/version` as (group, version); `v1` is the core group.
pub fn split_api_version(api_version: &str) -> (&str, &str) {
    match api_version.split_once('/') {
        Some((group, version)) => (group, version),
        None => ("", api_version),
    }
}

/// A JSONPath of the simple dotted form (`.status.phase`) as field names.
pub fn field_path(path: &str) -> Vec<String> {
    path.trim_start_matches('.')
        .split('.')
        .filter(|field| !field.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// How a strategic merge treats one list field.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ListRule {
    /// Elements merge by the value of one key.
    Key(&'static str),
    /// Primitive elements merge as a set.
    Set,
    /// The patch replaces the list.
    Replace,
}

/// The strategic merge rule of the list at `path` in an object of
/// `group`/`kind`.
pub fn list_rule(group: &str, kind: &str, path: &[&str]) -> ListRule {
    match path {
        ["metadata", "finalizers"] => return ListRule::Set,
        ["metadata", "ownerReferences"] => return ListRule::Key("uid"),
        ["status", "conditions"] => return ListRule::Key("type"),
        _ => {}
    }
    match (group, kind, path) {
        ("", "Node", ["status", "addresses"]) => return ListRule::Key("type"),
        ("", "Node", ["spec", "podCIDRs"]) => return ListRule::Set,
        ("", "Pod", ["status", "podIPs" | "hostIPs"]) => return ListRule::Key("ip"),
        ("", "Service", ["spec", "ports"]) => return ListRule::Key("port"),
        _ => {}
    }
    let template: &[&str] = match (group, kind) {
        ("", "Pod") => &["spec"],
        ("", "PodTemplate") => &["template", "spec"],
        ("", "ReplicationController") | ("apps", _) | ("batch", "Job") => {
            &["spec", "template", "spec"]
        }
        ("batch", "CronJob") => &["spec", "jobTemplate", "spec", "template", "spec"],
        _ => return ListRule::Replace,
    };
    let Some(rest) = path.strip_prefix(template) else {
        return ListRule::Replace;
    };
    pod_spec_rule(rest)
}

/// The strategic merge rule of a list inside a PodSpec.
fn pod_spec_rule(path: &[&str]) -> ListRule {
    match path {
        ["containers" | "initContainers" | "ephemeralContainers"] => ListRule::Key("name"),
        ["containers" | "initContainers" | "ephemeralContainers", "ports"] => {
            ListRule::Key("containerPort")
        }
        ["containers" | "initContainers" | "ephemeralContainers", "env"] => ListRule::Key("name"),
        ["containers" | "initContainers" | "ephemeralContainers", "volumeMounts"] => {
            ListRule::Key("mountPath")
        }
        ["containers" | "initContainers" | "ephemeralContainers", "volumeDevices"] => {
            ListRule::Key("devicePath")
        }
        ["containers" | "initContainers" | "ephemeralContainers", "resizePolicy"] => {
            ListRule::Key("resourceName")
        }
        ["volumes" | "imagePullSecrets" | "resourceClaims" | "schedulingGates"] => {
            ListRule::Key("name")
        }
        ["hostAliases"] => ListRule::Key("ip"),
        ["topologySpreadConstraints"] => ListRule::Key("topologyKey"),
        _ => ListRule::Replace,
    }
}
