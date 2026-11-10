//! `meta.k8s.io/v1` Table: the columns `kubectl get` prints, computed on the
//! server as the Kubernetes API server computes them.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use serde_json::{Map, Value, json};

use crate::{
    clock::{self, Instant},
    consts::table::{AGE, NAME},
    json, quantity,
    registry::Resource,
};

/// What a Table row carries as `object`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Include {
    None,
    Metadata,
    Object,
}

impl Include {
    pub fn of(query: Option<&str>) -> Self {
        match query {
            Some("None") => Self::None,
            Some("Object") => Self::Object,
            _ => Self::Metadata,
        }
    }
}

/// Which representation an `Accept` header asks for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Form {
    Object,
    Table,
    Metadata,
}

impl Form {
    pub fn of(accept: &str) -> Self {
        for media in accept.split(',') {
            let media = media.trim();
            if media.contains("as=Table") {
                return Self::Table;
            }
            if media.contains("as=PartialObjectMetadata") {
                return Self::Metadata;
            }
            if media.starts_with("application/json") || media.starts_with("*/*")
            {
                return Self::Object;
            }
        }
        Self::Object
    }
}

/// One column of a table answer.
pub(crate) struct Col {
    pub(crate) name: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) format: &'static str,
    pub(crate) priority: i64,
    pub(crate) description: &'static str,
}

/// A string column.
pub(crate) const fn col(
    name: &'static str,
    priority: i64,
    description: &'static str,
) -> Col {
    Col {
        name,
        kind: "string",
        format: "",
        priority,
        description,
    }
}

const fn int(
    name: &'static str,
    priority: i64,
    description: &'static str,
) -> Col {
    Col {
        name,
        kind: "integer",
        format: "",
        priority,
        description,
    }
}

fn columns_of(resource: &Resource) -> Vec<Col> {
    match (resource.group.as_str(), resource.kind.as_str()) {
        ("", "Namespace") => {
            vec![NAME, col("Status", 0, "The status of the namespace"), AGE]
        }
        ("", "Node") => vec![
            NAME,
            col("Status", 0, "The status of the node"),
            col("Roles", 0, "The roles of the node"),
            AGE,
            col("Version", 0, "Kubelet Version reported by the node."),
            col(
                "Internal-IP",
                1,
                "List of internal IPs (if any) reported by the node",
            ),
            col(
                "External-IP",
                1,
                "List of external IPs (if any) reported by the node",
            ),
            col(
                "OS-Image",
                1,
                "OS Image reported by the node from /etc/os-release (e.g. Debian GNU/Linux 7 (wheezy)).",
            ),
            col(
                "Kernel-Version",
                1,
                "Kernel Version reported by the node from 'uname -r' (e.g. 3.16.0-0.bpo.4-amd64).",
            ),
            col(
                "Container-Runtime",
                1,
                "Container runtime version reported by the node through runtime remote API (e.g. containerd://1.4.2).",
            ),
        ],
        ("", "Pod") => vec![
            NAME,
            col(
                "Ready",
                0,
                "The aggregate readiness state of this pod for accepting traffic.",
            ),
            col(
                "Status",
                0,
                "The aggregate status of the containers in this pod.",
            ),
            col(
                "Restarts",
                0,
                "The number of times the containers in this pod have been restarted and when the last container in this pod has restarted.",
            ),
            AGE,
            col(
                "IP",
                1,
                "IP address allocated to the pod. Routable at least within the cluster. Empty if not yet allocated.",
            ),
            col(
                "Node",
                1,
                "NodeName is a request to schedule this pod onto a specific node.",
            ),
            col(
                "Nominated Node",
                1,
                "nominatedNodeName is set only when this pod preempts other pods on the node.",
            ),
            col(
                "Readiness Gates",
                1,
                "If specified, all readiness gates will be evaluated for pod readiness.",
            ),
        ],
        ("", "Service") => vec![
            NAME,
            col("Type", 0, "type determines how the Service is exposed."),
            col(
                "Cluster-IP",
                0,
                "clusterIP is the IP address of the service.",
            ),
            col(
                "External-IP",
                0,
                "externalIPs is a list of IP addresses for which nodes in the cluster will also accept traffic for this service.",
            ),
            col(
                "Port(s)",
                0,
                "The list of ports that are exposed by this service.",
            ),
            AGE,
            col(
                "Selector",
                1,
                "Route service traffic to pods with label keys and values matching this selector.",
            ),
        ],
        ("", "ConfigMap") => vec![
            NAME,
            int("Data", 0, "Data contains the configuration data."),
            AGE,
        ],
        ("", "Secret") => vec![
            NAME,
            col(
                "Type",
                0,
                "Used to facilitate programmatic handling of secret data.",
            ),
            int("Data", 0, "Data contains the secret data."),
            AGE,
        ],
        ("", "ServiceAccount") => vec![
            NAME,
            int("Secrets", 0, "Secrets of the service account."),
            AGE,
        ],
        ("", "Endpoints") => {
            vec![NAME, col("Endpoints", 0, "Endpoints of the service."), AGE]
        }
        ("", "PersistentVolume") => vec![
            NAME,
            col(
                "Capacity",
                0,
                "capacity is the description of the persistent volume's resources and capacity.",
            ),
            col(
                "Access Modes",
                0,
                "accessModes contains all ways the volume can be mounted.",
            ),
            col(
                "Reclaim Policy",
                0,
                "persistentVolumeReclaimPolicy defines what happens to a persistent volume when released from its claim.",
            ),
            col(
                "Status",
                0,
                "phase indicates if a volume is available, bound to a claim, or released by a claim.",
            ),
            col(
                "Claim",
                0,
                "claimRef is part of a bi-directional binding between PersistentVolume and PersistentVolumeClaim.",
            ),
            col(
                "StorageClass",
                0,
                "storageClassName is the name of StorageClass to which this persistent volume belongs.",
            ),
            col(
                "VolumeAttributesClass",
                0,
                "Name of VolumeAttributesClass to which this persistent volume belongs.",
            ),
            col(
                "Reason",
                0,
                "reason is a brief CamelCase string that describes any failure.",
            ),
            AGE,
            col(
                "VolumeMode",
                1,
                "volumeMode defines if a volume is intended to be used with a formatted filesystem or to remain in raw block state.",
            ),
        ],
        ("", "PersistentVolumeClaim") => vec![
            NAME,
            col(
                "Status",
                0,
                "phase represents the current phase of PersistentVolumeClaim.",
            ),
            col(
                "Volume",
                0,
                "volumeName is the binding reference to the PersistentVolume backing this claim.",
            ),
            col(
                "Capacity",
                0,
                "capacity represents the actual resources of the underlying volume.",
            ),
            col(
                "Access Modes",
                0,
                "accessModes contains the desired access modes the volume should have.",
            ),
            col(
                "StorageClass",
                0,
                "storageClassName is the name of the StorageClass required by the claim.",
            ),
            col(
                "VolumeAttributesClass",
                0,
                "volumeAttributesClassName may be used to set the VolumeAttributesClass used by this claim.",
            ),
            AGE,
            col(
                "VolumeMode",
                1,
                "volumeMode defines what type of volume is required by the claim.",
            ),
        ],
        ("", "Event") => vec![
            col("Last Seen", 0, "Time when last occurrence happened."),
            col("Type", 0, "Type of this event (Normal, Warning)."),
            col(
                "Reason",
                0,
                "This should be a short, machine understandable string that gives the reason for the transition into the object's current status.",
            ),
            col("Object", 0, "The object that this event is about."),
            col(
                "Message",
                0,
                "A human-readable description of the status of this operation.",
            ),
        ],
        ("apps", "Deployment") => vec![
            NAME,
            col("Ready", 0, "Number of the pod with ready state"),
            int(
                "Up-to-date",
                0,
                "Total number of non-terminated pods targeted by this deployment that have the desired template spec.",
            ),
            int(
                "Available",
                0,
                "Total number of available pods (ready for at least minReadySeconds) targeted by this deployment.",
            ),
            AGE,
            col("Containers", 1, "Names of each container in the template."),
            col(
                "Images",
                1,
                "Images referenced by each container in the template.",
            ),
            col("Selector", 1, "Label selector for pods."),
        ],
        ("apps", "ReplicaSet") | ("", "ReplicationController") => vec![
            NAME,
            int("Desired", 0, "Replicas is the number of desired replicas."),
            int(
                "Current",
                0,
                "Replicas is the most recently observed number of replicas.",
            ),
            int(
                "Ready",
                0,
                "The number of ready replicas for this replica set.",
            ),
            AGE,
            col("Containers", 1, "Names of each container in the template."),
            col(
                "Images",
                1,
                "Images referenced by each container in the template.",
            ),
            col(
                "Selector",
                1,
                "Selector is a label query over pods that should match the replica count.",
            ),
        ],
        ("apps", "StatefulSet") => vec![
            NAME,
            col("Ready", 0, "Number of the pod with ready state"),
            AGE,
            col("Containers", 1, "Names of each container in the template."),
            col(
                "Images",
                1,
                "Images referenced by each container in the template.",
            ),
        ],
        ("apps", "DaemonSet") => vec![
            NAME,
            int(
                "Desired",
                0,
                "The total number of nodes that should be running the daemon pod.",
            ),
            int(
                "Current",
                0,
                "The number of nodes that are running at least 1 daemon pod and are supposed to run the daemon pod.",
            ),
            int(
                "Ready",
                0,
                "numberReady is the number of nodes that should be running the daemon pod and have one or more of the daemon pod running and ready.",
            ),
            int(
                "Up-to-date",
                0,
                "The total number of nodes that are running updated daemon pod",
            ),
            int(
                "Available",
                0,
                "The number of nodes that should be running the daemon pod and have one or more of the daemon pod running and available.",
            ),
            col(
                "Node Selector",
                0,
                "NodeSelector is a selector which must be true for the pod to fit on a node.",
            ),
            AGE,
        ],
        ("batch", "Job") => vec![
            NAME,
            col("Status", 0, "Status of the job."),
            col("Completions", 0, "The completion status of the job"),
            col("Duration", 0, "Time required to complete the job."),
            AGE,
        ],
        ("batch", "CronJob") => vec![
            NAME,
            col("Schedule", 0, "The schedule in Cron format."),
            col("Timezone", 0, "The time zone name for the given schedule."),
            col(
                "Suspend",
                0,
                "This flag tells the controller to suspend subsequent executions.",
            ),
            int("Active", 0, "A list of pointers to currently running jobs."),
            col(
                "Last Schedule",
                0,
                "Information when was the last time the job was successfully scheduled.",
            ),
            AGE,
        ],
        ("storage.k8s.io", "StorageClass") => vec![
            NAME,
            col(
                "Provisioner",
                0,
                "provisioner indicates the type of the provisioner.",
            ),
            col(
                "ReclaimPolicy",
                0,
                "reclaimPolicy controls the reclaimPolicy for dynamically provisioned PersistentVolumes of this storage class.",
            ),
            col(
                "VolumeBindingMode",
                0,
                "volumeBindingMode indicates how PersistentVolumeClaims should be provisioned and bound.",
            ),
            col(
                "AllowVolumeExpansion",
                0,
                "allowVolumeExpansion shows whether the storage class allow volume expand.",
            ),
            AGE,
        ],
        ("coordination.k8s.io", "Lease") => vec![
            NAME,
            col(
                "Holder",
                0,
                "holderIdentity contains the identity of the holder of a current lease.",
            ),
            AGE,
        ],
        ("node.k8s.io", "RuntimeClass") => vec![
            NAME,
            col(
                "Handler",
                0,
                "handler specifies the underlying runtime and configuration that the CRI implementation will use to handle pods of this class.",
            ),
            AGE,
        ],
        ("scheduling.k8s.io", "PriorityClass") => vec![
            NAME,
            int(
                "Value",
                0,
                "value represents the integer value of this priority class.",
            ),
            col(
                "Global-Default",
                0,
                "globalDefault specifies whether this PriorityClass should be considered as the default priority.",
            ),
            col(
                "PreemptionPolicy",
                0,
                "preemptionPolicy is the Policy for preempting pods with lower priority.",
            ),
            AGE,
        ],
        ("apiextensions.k8s.io", "CustomResourceDefinition") => vec![
            NAME,
            Col {
                name: "Created At",
                kind: "date",
                format: "",
                priority: 0,
                description: "The time the definition was created.",
            },
        ],
        ("polylogy.io", "Topology") => vec![
            NAME,
            int("Vertices", 0, "Vertices of the node graph."),
            int("Edges", 0, "Edges of the node graph."),
            col(
                "Accelerators",
                0,
                "Free and total functions per accelerator class.",
            ),
            AGE,
        ],
        ("polylogy.io", "AcceleratorClass") => vec![
            NAME,
            col("Resource", 0, "The resource name nodes advertise."),
            col("Vendor", 0, "The PCI vendor id."),
            col("Device-Bytes", 0, "Device memory per card."),
            AGE,
        ],
        ("polylogy.io", "DeviceLease") => vec![
            NAME,
            col("Node", 0, "The node the devices sit on."),
            col("Pod", 0, "The pod the lease belongs to."),
            col("Class", 0, "The accelerator class."),
            int("Count", 0, "The granted device count."),
            col("Devices", 0, "The devices in ring order."),
            col("Phase", 0, "The lease phase the node agent reports."),
            AGE,
        ],
        _ => vec![NAME, AGE],
    }
}

/// The column definitions of a resource.
pub fn definitions(resource: &Resource) -> Vec<Value> {
    if resource.custom && !resource.columns.is_empty() {
        let mut columns = vec![column_value(&NAME)];
        for column in &resource.columns {
            columns.push(json!({
                "name": column.name,
                "type": column.kind,
                "format": column.format,
                "description": column.description,
                "priority": column.priority,
            }));
        }
        if !resource
            .columns
            .iter()
            .any(|column| column.name == AGE.name)
        {
            columns.push(column_value(&AGE));
        }
        return columns;
    }
    columns_of(resource).iter().map(column_value).collect()
}

fn column_value(column: &Col) -> Value {
    json!({
        "name": column.name,
        "type": column.kind,
        "format": column.format,
        "description": column.description,
        "priority": column.priority,
    })
}

/// The cells of one object.
pub fn cells(resource: &Resource, object: &Value, now: Instant) -> Vec<Value> {
    let name = json!(json::name(object));
    let age = json!(clock::age(
        json::text(object, &["metadata", "creationTimestamp"]),
        now
    ));
    if resource.custom && !resource.columns.is_empty() {
        let mut cells = vec![name];
        for column in &resource.columns {
            let path: Vec<&str> =
                column.path.iter().map(String::as_str).collect();
            let cell = json::at(object, &path).cloned().unwrap_or(Value::Null);
            cells.push(match (column.kind.as_str(), &cell) {
                ("date", Value::String(stamp)) => json!(clock::age(stamp, now)),
                _ => cell,
            });
        }
        if !resource
            .columns
            .iter()
            .any(|column| column.name == AGE.name)
        {
            cells.push(age);
        }
        return cells;
    }
    let text = |path: &[&str]| json!(json::text(object, path));
    let count = |path: &[&str]| -> Value {
        match json::at(object, path) {
            Some(Value::Object(map)) => json!(map.len()),
            Some(Value::Array(items)) => json!(items.len()),
            _ => json!(0),
        }
    };
    let number = |path: &[&str]| json!(json::int_at(object, path).unwrap_or(0));
    let or_none = |text: String| {
        if text.is_empty() {
            String::from("<none>")
        } else {
            text
        }
    };
    match (resource.group.as_str(), resource.kind.as_str()) {
        ("", "Namespace") => vec![name, text(&["status", "phase"]), age],
        ("", "Node") => {
            let ready = json::condition(object, "Ready")
                .map(|c| json::text(c, &["status"]));
            let mut status = String::from(match ready {
                Some("True") => "Ready",
                Some("False") => "NotReady",
                _ => "Unknown",
            });
            if json::bool_at(object, &["spec", "unschedulable"]) == Some(true) {
                status.push_str(",SchedulingDisabled");
            }
            let roles: Vec<&str> = json::labels(object)
                .map(|labels| {
                    labels
                        .keys()
                        .filter_map(|key| {
                            key.strip_prefix("node-role.kubernetes.io/")
                        })
                        .collect()
                })
                .unwrap_or_default();
            let address = |kind: &str| -> String {
                let found: Vec<&str> =
                    json::list(object, &["status", "addresses"])
                        .iter()
                        .filter(|address| {
                            json::text(address, &["type"]) == kind
                        })
                        .map(|address| json::text(address, &["address"]))
                        .collect();
                or_none(found.join(","))
            };
            vec![
                name,
                json!(status),
                json!(or_none(roles.join(","))),
                age,
                text(&["status", "nodeInfo", "kubeletVersion"]),
                json!(address("InternalIP")),
                json!(address("ExternalIP")),
                json!(or_none(
                    json::text(object, &["status", "nodeInfo", "osImage"])
                        .to_owned()
                )),
                json!(or_none(
                    json::text(
                        object,
                        &["status", "nodeInfo", "kernelVersion"]
                    )
                    .to_owned()
                )),
                json!(or_none(
                    json::text(
                        object,
                        &["status", "nodeInfo", "containerRuntimeVersion"]
                    )
                    .to_owned()
                )),
            ]
        }
        ("", "Pod") => pod_cells(object, name, age),
        ("", "Service") => {
            let ports: Vec<String> = json::list(object, &["spec", "ports"])
                .iter()
                .map(|port| {
                    let number = json::int_at(port, &["port"]).unwrap_or(0);
                    let protocol =
                        json::str_at(port, &["protocol"]).unwrap_or("TCP");
                    match json::int_at(port, &["nodePort"]) {
                        Some(node) => format!("{number}:{node}/{protocol}"),
                        None => format!("{number}/{protocol}"),
                    }
                })
                .collect();
            let external: Vec<String> =
                json::list(object, &["spec", "externalIPs"])
                    .iter()
                    .map(json::scalar)
                    .collect();
            let selector: Vec<String> = json::at(object, &["spec", "selector"])
                .and_then(Value::as_object)
                .map(|map| {
                    map.iter()
                        .map(|(k, v)| format!("{k}={}", json::scalar(v)))
                        .collect()
                })
                .unwrap_or_default();
            vec![
                name,
                json!(
                    json::str_at(object, &["spec", "type"])
                        .unwrap_or("ClusterIP")
                ),
                json!(or_none(
                    json::text(object, &["spec", "clusterIP"]).to_owned()
                )),
                json!(or_none(external.join(","))),
                json!(or_none(ports.join(","))),
                age,
                json!(or_none(selector.join(","))),
            ]
        }
        ("", "ConfigMap") => {
            let data = json::at(object, &["data"])
                .and_then(Value::as_object)
                .map_or(0, Map::len)
                + json::at(object, &["binaryData"])
                    .and_then(Value::as_object)
                    .map_or(0, Map::len);
            vec![name, json!(data), age]
        }
        ("", "Secret") => vec![name, text(&["type"]), count(&["data"]), age],
        ("", "ServiceAccount") => vec![name, count(&["secrets"]), age],
        ("", "Endpoints") => {
            let mut endpoints = Vec::new();
            for subset in json::list(object, &["subsets"]) {
                for address in json::list(subset, &["addresses"]) {
                    for port in json::list(subset, &["ports"]) {
                        endpoints.push(format!(
                            "{}:{}",
                            json::text(address, &["ip"]),
                            json::int_at(port, &["port"]).unwrap_or(0)
                        ));
                    }
                }
            }
            vec![name, json!(or_none(endpoints.join(","))), age]
        }
        ("", "PersistentVolume") => {
            let claim = match json::at(object, &["spec", "claimRef"]) {
                Some(claim) => format!(
                    "{}/{}",
                    json::text(claim, &["namespace"]),
                    json::text(claim, &["name"])
                ),
                None => String::new(),
            };
            vec![
                name,
                text(&["spec", "capacity", "storage"]),
                json!(access_modes(json::list(
                    object,
                    &["spec", "accessModes"]
                ))),
                text(&["spec", "persistentVolumeReclaimPolicy"]),
                text(&["status", "phase"]),
                json!(claim),
                text(&["spec", "storageClassName"]),
                json!(or_none(
                    json::text(object, &["spec", "volumeAttributesClassName"])
                        .to_owned()
                )),
                text(&["status", "reason"]),
                age,
                json!(
                    json::str_at(object, &["spec", "volumeMode"])
                        .unwrap_or("Filesystem")
                ),
            ]
        }
        ("", "PersistentVolumeClaim") => vec![
            name,
            text(&["status", "phase"]),
            text(&["spec", "volumeName"]),
            text(&["status", "capacity", "storage"]),
            json!(access_modes(json::list(object, &["status", "accessModes"]))),
            text(&["spec", "storageClassName"]),
            json!(or_none(
                json::text(object, &["spec", "volumeAttributesClassName"])
                    .to_owned()
            )),
            age,
            json!(
                json::str_at(object, &["spec", "volumeMode"])
                    .unwrap_or("Filesystem")
            ),
        ],
        ("", "Event") => {
            let last = json::str_at(object, &["lastTimestamp"])
                .or_else(|| json::str_at(object, &["eventTime"]))
                .or_else(|| {
                    json::str_at(object, &["metadata", "creationTimestamp"])
                })
                .unwrap_or_default();
            let involved = format!(
                "{}/{}",
                json::text(object, &["involvedObject", "kind"])
                    .to_ascii_lowercase(),
                json::text(object, &["involvedObject", "name"])
            );
            vec![
                json!(clock::age(last, now)),
                text(&["type"]),
                text(&["reason"]),
                json!(involved),
                text(&["message"]),
            ]
        }
        ("apps", "Deployment") => {
            let replicas =
                json::int_at(object, &["spec", "replicas"]).unwrap_or(1);
            let ready =
                json::int_at(object, &["status", "readyReplicas"]).unwrap_or(0);
            let mut cells = vec![
                name,
                json!(format!("{ready}/{replicas}")),
                number(&["status", "updatedReplicas"]),
                number(&["status", "availableReplicas"]),
                age,
            ];
            cells.extend(template_cells(object, &["spec", "template", "spec"]));
            cells.push(json!(selector_text(json::at(
                object,
                &["spec", "selector"]
            ))));
            cells
        }
        ("apps", "ReplicaSet") | ("", "ReplicationController") => {
            let mut cells = vec![
                name,
                json!(json::int_at(object, &["spec", "replicas"]).unwrap_or(1)),
                number(&["status", "replicas"]),
                number(&["status", "readyReplicas"]),
                age,
            ];
            cells.extend(template_cells(object, &["spec", "template", "spec"]));
            cells.push(json!(selector_text(json::at(
                object,
                &["spec", "selector"]
            ))));
            cells
        }
        ("apps", "StatefulSet") => {
            let replicas =
                json::int_at(object, &["spec", "replicas"]).unwrap_or(1);
            let ready =
                json::int_at(object, &["status", "readyReplicas"]).unwrap_or(0);
            let mut cells =
                vec![name, json!(format!("{ready}/{replicas}")), age];
            cells.extend(template_cells(object, &["spec", "template", "spec"]));
            cells
        }
        ("apps", "DaemonSet") => {
            let selector: Vec<String> =
                json::at(object, &["spec", "template", "spec", "nodeSelector"])
                    .and_then(Value::as_object)
                    .map(|map| {
                        map.iter()
                            .map(|(k, v)| format!("{k}={}", json::scalar(v)))
                            .collect()
                    })
                    .unwrap_or_default();
            vec![
                name,
                number(&["status", "desiredNumberScheduled"]),
                number(&["status", "currentNumberScheduled"]),
                number(&["status", "numberReady"]),
                number(&["status", "updatedNumberScheduled"]),
                number(&["status", "numberAvailable"]),
                json!(or_none(selector.join(","))),
                age,
            ]
        }
        ("batch", "Job") => {
            let completions =
                json::int_at(object, &["spec", "completions"]).unwrap_or(1);
            let succeeded =
                json::int_at(object, &["status", "succeeded"]).unwrap_or(0);
            let status =
                if json::condition(object, "Complete").is_some_and(|c| {
                    json::text(c, &["status"])
                        == json::ConditionStatus::True.name()
                }) {
                    "Complete"
                } else if json::condition(object, "Failed").is_some_and(|c| {
                    json::text(c, &["status"])
                        == json::ConditionStatus::True.name()
                }) {
                    "Failed"
                } else if json::bool_at(object, &["spec", "suspend"])
                    == Some(true)
                {
                    "Suspended"
                } else {
                    "Running"
                };
            let duration = match (
                json::str_at(object, &["status", "startTime"])
                    .and_then(Instant::parse),
                json::str_at(object, &["status", "completionTime"])
                    .and_then(Instant::parse),
            ) {
                (Some(start), Some(end)) => clock::human(start.secs_until(end)),
                (Some(start), None) => clock::human(start.secs_until(now)),
                _ => String::new(),
            };
            vec![
                name,
                json!(status),
                json!(format!("{succeeded}/{completions}")),
                json!(duration),
                age,
            ]
        }
        ("batch", "CronJob") => {
            let last = json::str_at(object, &["status", "lastScheduleTime"])
                .map_or_else(
                    || String::from("<none>"),
                    |stamp| clock::age(stamp, now),
                );
            vec![
                name,
                text(&["spec", "schedule"]),
                json!(or_none(
                    json::text(object, &["spec", "timeZone"]).to_owned()
                )),
                json!(
                    json::bool_at(object, &["spec", "suspend"])
                        .unwrap_or(false)
                        .to_string()
                ),
                count(&["status", "active"]),
                json!(last),
                age,
            ]
        }
        ("storage.k8s.io", "StorageClass") => {
            let mut class = json::name(object).to_owned();
            if json::annotation(
                object,
                "storageclass.kubernetes.io/is-default-class",
            ) == Some("true")
            {
                class.push_str(" (default)");
            }
            vec![
                json!(class),
                text(&["provisioner"]),
                json!(
                    json::str_at(object, &["reclaimPolicy"])
                        .unwrap_or("Delete")
                ),
                json!(
                    json::str_at(object, &["volumeBindingMode"])
                        .unwrap_or("Immediate")
                ),
                json!(
                    json::bool_at(object, &["allowVolumeExpansion"])
                        .unwrap_or(false)
                        .to_string()
                ),
                age,
            ]
        }
        ("coordination.k8s.io", "Lease") => {
            vec![name, text(&["spec", "holderIdentity"]), age]
        }
        ("node.k8s.io", "RuntimeClass") => vec![name, text(&["handler"]), age],
        ("scheduling.k8s.io", "PriorityClass") => vec![
            name,
            number(&["value"]),
            json!(
                json::bool_at(object, &["globalDefault"])
                    .unwrap_or(false)
                    .to_string()
            ),
            json!(
                json::str_at(object, &["preemptionPolicy"])
                    .unwrap_or("PreemptLowerPriority")
            ),
            age,
        ],
        ("apiextensions.k8s.io", "CustomResourceDefinition") => {
            vec![name, text(&["metadata", "creationTimestamp"])]
        }
        ("polylogy.io", "Topology") => {
            let accelerators: Vec<String> =
                json::at(object, &["status", "accelerators"])
                    .and_then(Value::as_object)
                    .map(|map| {
                        map.iter()
                            .map(|(class, entry)| {
                                format!(
                                    "{class}={}/{}",
                                    json::int_at(entry, &["free"]).unwrap_or(0),
                                    json::int_at(entry, &["total"])
                                        .unwrap_or(0)
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            vec![
                name,
                json!(
                    json::list(object, &["status", "graph", "vertices"]).len()
                ),
                json!(json::list(object, &["status", "graph", "edges"]).len()),
                json!(or_none(accelerators.join(","))),
                age,
            ]
        }
        ("polylogy.io", "AcceleratorClass") => vec![
            name,
            text(&["spec", "name"]),
            json!(format!(
                "{:04x}",
                json::int_at(object, &["spec", "vendor"]).unwrap_or(0)
            )),
            json!(quantity::text_units(
                json::int_at(object, &["spec", "device_bytes"]).unwrap_or(0)
            )),
            age,
        ],
        ("polylogy.io", "DeviceLease") => {
            let devices: Vec<&str> = json::list(object, &["spec", "devices"])
                .iter()
                .map(|device| {
                    json::str_at(device, &["bdf"])
                        .or_else(|| device.as_str())
                        .unwrap_or_default()
                })
                .collect();
            vec![
                name,
                text(&["spec", "nodeName"]),
                text(&["spec", "pod", "name"]),
                text(&["spec", "class"]),
                number(&["spec", "count"]),
                json!(or_none(devices.join(","))),
                text(&["status", "phase"]),
                age,
            ]
        }
        _ => vec![name, age],
    }
}

fn access_modes(modes: &[Value]) -> String {
    let short: Vec<&str> = modes
        .iter()
        .filter_map(Value::as_str)
        .map(|mode| match mode {
            "ReadWriteOnce" => "RWO",
            "ReadOnlyMany" => "ROX",
            "ReadWriteMany" => "RWX",
            "ReadWriteOncePod" => "RWOP",
            other => other,
        })
        .collect();
    short.join(",")
}

fn template_cells(object: &Value, spec: &[&str]) -> Vec<Value> {
    let mut path: Vec<&str> = spec.to_vec();
    path.push("containers");
    let containers = json::list(object, &path);
    let names: Vec<&str> = containers
        .iter()
        .map(|c| json::text(c, &["name"]))
        .collect();
    let images: Vec<&str> = containers
        .iter()
        .map(|c| json::text(c, &["image"]))
        .collect();
    vec![json!(names.join(",")), json!(images.join(","))]
}

fn selector_text(selector: Option<&Value>) -> String {
    let parsed = crate::select::Selector::from_object(selector);
    let text = parsed.text();
    if text.is_empty() {
        String::from("<none>")
    } else {
        text
    }
}

/// The READY, STATUS and RESTARTS of a pod, as kubectl shows them.
fn pod_cells(object: &Value, name: Value, age: Value) -> Vec<Value> {
    let containers = json::list(object, &["spec", "containers"]);
    let statuses = json::list(object, &["status", "containerStatuses"]);
    let total = containers.len();
    let mut ready = 0usize;
    let mut restarts = 0i64;
    let mut reason = json::str_at(object, &["status", "reason"])
        .or_else(|| json::str_at(object, &["status", "phase"]))
        .unwrap_or("Pending")
        .to_owned();
    let init_statuses =
        json::list(object, &["status", "initContainerStatuses"]);
    let init_total = json::list(object, &["spec", "initContainers"]).len();
    let mut initializing = false;
    for (index, status) in init_statuses.iter().enumerate() {
        restarts += json::int_at(status, &["restartCount"]).unwrap_or(0);
        if json::int_at(status, &["state", "terminated", "exitCode"]) == Some(0)
        {
            continue;
        }
        if let Some(waiting) =
            json::str_at(status, &["state", "waiting", "reason"])
            && waiting != "PodInitializing"
        {
            reason = format!("Init:{waiting}");
        } else if let Some(terminated) =
            json::str_at(status, &["state", "terminated", "reason"])
        {
            reason = format!("Init:{terminated}");
        } else {
            reason = format!("Init:{index}/{init_total}");
        }
        initializing = true;
        break;
    }
    if !initializing {
        for status in statuses.iter().rev() {
            restarts += json::int_at(status, &["restartCount"]).unwrap_or(0);
            if let Some(waiting) =
                json::str_at(status, &["state", "waiting", "reason"])
            {
                waiting.clone_into(&mut reason);
            } else if let Some(terminated) =
                json::str_at(status, &["state", "terminated", "reason"])
            {
                terminated.clone_into(&mut reason);
            } else if json::at(status, &["state", "terminated"]).is_some() {
                let code =
                    json::int_at(status, &["state", "terminated", "exitCode"])
                        .unwrap_or(0);
                reason = format!("ExitCode:{code}");
            } else if json::bool_at(status, &["ready"]) == Some(true)
                && json::at(status, &["state", "running"]).is_some()
            {
                ready += 1;
            }
        }
        if reason == "Completed" && ready > 0 {
            reason = String::from("Running");
        }
    }
    if json::deleting(object) {
        reason = if json::text(object, &["status", "reason"]) == "NodeLost" {
            String::from("Unknown")
        } else {
            String::from("Terminating")
        };
    }
    let node = json::str_at(object, &["spec", "nodeName"]).unwrap_or("<none>");
    let ip = json::str_at(object, &["status", "podIP"]).unwrap_or("<none>");
    let nominated = json::str_at(object, &["status", "nominatedNodeName"])
        .unwrap_or("<none>");
    let gates = json::list(object, &["spec", "readinessGates"]);
    let gates = if gates.is_empty() {
        String::from("<none>")
    } else {
        let met = gates
            .iter()
            .filter(|gate| {
                json::condition(object, json::text(gate, &["conditionType"]))
                    .is_some_and(|c| {
                        json::text(c, &["status"])
                            == json::ConditionStatus::True.name()
                    })
            })
            .count();
        format!("{met}/{}", gates.len())
    };
    vec![
        name,
        json!(format!("{ready}/{total}")),
        json!(reason),
        json!(restarts),
        age,
        json!(ip),
        json!(node),
        json!(nominated),
        json!(gates),
    ]
}

/// The `object` of one row.
pub fn row_object(object: &Value, include: Include) -> Option<Value> {
    match include {
        Include::None => None,
        Include::Object => Some(object.clone()),
        Include::Metadata => Some(partial(object)),
    }
}

/// `PartialObjectMetadata` of an object.
pub fn partial(object: &Value) -> Value {
    json!({
        "kind": "PartialObjectMetadata",
        "apiVersion": "meta.k8s.io/v1",
        "metadata": object.get("metadata").cloned().unwrap_or_else(|| json!({})),
    })
}

/// One row.
pub fn row(
    resource: &Resource,
    object: &Value,
    now: Instant,
    include: Include,
) -> Value {
    let mut row = Map::new();
    row.insert(
        "cells".to_string(),
        Value::Array(cells(resource, object, now)),
    );
    if let Some(object) = row_object(object, include) {
        row.insert("object".to_string(), object);
    }
    Value::Object(row)
}

/// A whole Table.
pub fn table(
    resource: &Resource,
    objects: &[Value],
    now: Instant,
    include: Include,
    version: &str,
    next: Option<&str>,
    headers: bool,
) -> Value {
    let rows: Vec<Value> = objects
        .iter()
        .map(|object| row(resource, object, now, include))
        .collect();
    let mut meta = Map::new();
    meta.insert("resourceVersion".to_string(), json!(version));
    if let Some(next) = next {
        meta.insert("continue".to_string(), json!(next));
    }
    let columns = if headers {
        definitions(resource)
    } else {
        Vec::new()
    };
    json!({
        "kind": "Table",
        "apiVersion": "meta.k8s.io/v1",
        "metadata": meta,
        "columnDefinitions": columns,
        "rows": rows,
    })
}
