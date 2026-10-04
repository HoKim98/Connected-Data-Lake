//! Kubernetes protobuf request bodies as JSON.
//!
//! kubectl's typed clients (`kubectl create namespace`, `create configmap`,
//! `create deployment`, eviction and the like) send
//! `application/vnd.kubernetes.protobuf`: the magic `k8s\0`, then a
//! `runtime.Unknown` whose `typeMeta` names the kind and whose `raw` holds
//! the object. The table below carries the field numbers of the
//! `generated.proto` messages these clients write; a field outside it drops.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
};

use base64::Engine as _;
use serde_json::{Map, Value, json};

/// How one field reads.
#[derive(Copy, Clone)]
enum Ty {
    Str,
    Bool,
    Int,
    Msg(&'static str),
    MapStr,
    MapBytes,
    MapQuantity,
    Time,
    IntOrString,
}

/// One field: number, JSON name, type, repeated.
type Field = (u32, &'static str, Ty, bool);

const fn f(number: u32, name: &'static str, ty: Ty) -> Field {
    (number, name, ty, false)
}

const fn r(number: u32, name: &'static str, ty: Ty) -> Field {
    (number, name, ty, true)
}

use Ty::{Bool, Int, IntOrString, MapBytes, MapQuantity, MapStr, Msg, Str, Time};

fn schema(message: &str) -> &'static [Field] {
    match message {
        "ObjectMeta" => { const T: &[Field] = &[
            f(1, "name", Str),
            f(2, "generateName", Str),
            f(3, "namespace", Str),
            f(5, "uid", Str),
            f(6, "resourceVersion", Str),
            f(7, "generation", Int),
            f(8, "creationTimestamp", Time),
            f(9, "deletionTimestamp", Time),
            f(10, "deletionGracePeriodSeconds", Int),
            f(11, "labels", MapStr),
            f(12, "annotations", MapStr),
            r(13, "ownerReferences", Msg("OwnerReference")),
            r(14, "finalizers", Str),
        ]; T },
        "OwnerReference" => { const T: &[Field] = &[
            f(1, "kind", Str),
            f(3, "name", Str),
            f(4, "uid", Str),
            f(5, "apiVersion", Str),
            f(6, "controller", Bool),
            f(7, "blockOwnerDeletion", Bool),
        ]; T },
        "LabelSelector" => { const T: &[Field] = &[f(1, "matchLabels", MapStr), r(2, "matchExpressions", Msg("Requirement"))]; T },
        "Requirement" => { const T: &[Field] = &[f(1, "key", Str), f(2, "operator", Str), r(3, "values", Str)]; T },
        "ObjectReference" => { const T: &[Field] = &[
            f(1, "kind", Str),
            f(2, "namespace", Str),
            f(3, "name", Str),
            f(4, "uid", Str),
            f(5, "apiVersion", Str),
            f(6, "resourceVersion", Str),
            f(7, "fieldPath", Str),
        ]; T },
        "LocalObjectReference" => { const T: &[Field] = &[f(1, "name", Str)]; T },
        "Namespace" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("NamespaceSpec"))]; T },
        "NamespaceSpec" => { const T: &[Field] = &[r(1, "finalizers", Str)]; T },
        "ConfigMap" => { const T: &[Field] = &[
            f(1, "metadata", Msg("ObjectMeta")),
            f(2, "data", MapStr),
            f(3, "binaryData", MapBytes),
            f(4, "immutable", Bool),
        ]; T },
        "Secret" => { const T: &[Field] = &[
            f(1, "metadata", Msg("ObjectMeta")),
            f(2, "data", MapBytes),
            f(3, "type", Str),
            f(4, "stringData", MapStr),
            f(5, "immutable", Bool),
        ]; T },
        "ServiceAccount" => { const T: &[Field] = &[
            f(1, "metadata", Msg("ObjectMeta")),
            r(2, "secrets", Msg("ObjectReference")),
            r(3, "imagePullSecrets", Msg("LocalObjectReference")),
            f(4, "automountServiceAccountToken", Bool),
        ]; T },
        "Service" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("ServiceSpec"))]; T },
        "ServiceSpec" => { const T: &[Field] = &[
            r(1, "ports", Msg("ServicePort")),
            f(2, "selector", MapStr),
            f(3, "clusterIP", Str),
            f(4, "type", Str),
            r(5, "externalIPs", Str),
            f(7, "sessionAffinity", Str),
            f(8, "loadBalancerIP", Str),
            r(9, "loadBalancerSourceRanges", Str),
            f(10, "externalName", Str),
            f(11, "externalTrafficPolicy", Str),
            f(12, "healthCheckNodePort", Int),
            f(13, "publishNotReadyAddresses", Bool),
            f(17, "ipFamilyPolicy", Str),
            r(18, "clusterIPs", Str),
            r(19, "ipFamilies", Str),
            f(20, "allocateLoadBalancerNodePorts", Bool),
            f(21, "loadBalancerClass", Str),
            f(22, "internalTrafficPolicy", Str),
        ]; T },
        "ServicePort" => { const T: &[Field] = &[
            f(1, "name", Str),
            f(2, "protocol", Str),
            f(3, "port", Int),
            f(4, "targetPort", IntOrString),
            f(5, "nodePort", Int),
            f(6, "appProtocol", Str),
        ]; T },
        "Pod" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("PodSpec"))]; T },
        "PodTemplateSpec" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("PodSpec"))]; T },
        "PodSpec" => { const T: &[Field] = &[
            r(1, "volumes", Msg("Volume")),
            r(2, "containers", Msg("Container")),
            f(3, "restartPolicy", Str),
            f(4, "terminationGracePeriodSeconds", Int),
            f(5, "activeDeadlineSeconds", Int),
            f(6, "dnsPolicy", Str),
            f(7, "nodeSelector", MapStr),
            f(8, "serviceAccountName", Str),
            f(10, "nodeName", Str),
            f(11, "hostNetwork", Bool),
            f(12, "hostPID", Bool),
            f(13, "hostIPC", Bool),
            r(15, "imagePullSecrets", Msg("LocalObjectReference")),
            f(16, "hostname", Str),
            f(17, "subdomain", Str),
            f(19, "schedulerName", Str),
            r(20, "initContainers", Msg("Container")),
            f(21, "automountServiceAccountToken", Bool),
            r(22, "tolerations", Msg("Toleration")),
            f(24, "priorityClassName", Str),
            f(25, "priority", Int),
            f(29, "runtimeClassName", Str),
            f(30, "enableServiceLinks", Bool),
        ]; T },
        "Volume" => { const T: &[Field] = &[f(1, "name", Str)]; T },
        "Container" => { const T: &[Field] = &[
            f(1, "name", Str),
            f(2, "image", Str),
            r(3, "command", Str),
            r(4, "args", Str),
            f(5, "workingDir", Str),
            r(6, "ports", Msg("ContainerPort")),
            r(7, "env", Msg("EnvVar")),
            f(8, "resources", Msg("ResourceRequirements")),
            r(9, "volumeMounts", Msg("VolumeMount")),
            f(13, "terminationMessagePath", Str),
            f(14, "imagePullPolicy", Str),
            f(16, "stdin", Bool),
            f(17, "stdinOnce", Bool),
            f(18, "tty", Bool),
            f(20, "terminationMessagePolicy", Str),
        ]; T },
        "ContainerPort" => { const T: &[Field] = &[
            f(1, "name", Str),
            f(2, "hostPort", Int),
            f(3, "containerPort", Int),
            f(4, "protocol", Str),
            f(5, "hostIP", Str),
        ]; T },
        "EnvVar" => { const T: &[Field] = &[f(1, "name", Str), f(2, "value", Str)]; T },
        "ResourceRequirements" => { const T: &[Field] = &[f(1, "limits", MapQuantity), f(2, "requests", MapQuantity)]; T },
        "VolumeMount" => { const T: &[Field] = &[
            f(1, "name", Str),
            f(2, "readOnly", Bool),
            f(3, "mountPath", Str),
            f(4, "subPath", Str),
        ]; T },
        "Toleration" => { const T: &[Field] = &[
            f(1, "key", Str),
            f(2, "operator", Str),
            f(3, "value", Str),
            f(4, "effect", Str),
            f(5, "tolerationSeconds", Int),
        ]; T },
        "Deployment" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("DeploymentSpec"))]; T },
        "DeploymentSpec" => { const T: &[Field] = &[
            f(1, "replicas", Int),
            f(2, "selector", Msg("LabelSelector")),
            f(3, "template", Msg("PodTemplateSpec")),
            f(4, "strategy", Msg("DeploymentStrategy")),
            f(5, "minReadySeconds", Int),
            f(7, "paused", Bool),
            f(9, "progressDeadlineSeconds", Int),
        ]; T },
        "DeploymentStrategy" => { const T: &[Field] = &[f(1, "type", Str), f(2, "rollingUpdate", Msg("RollingUpdate"))]; T },
        "RollingUpdate" => { const T: &[Field] = &[f(1, "maxUnavailable", IntOrString), f(2, "maxSurge", IntOrString)]; T },
        "Job" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("JobSpec"))]; T },
        "JobSpec" => { const T: &[Field] = &[
            f(1, "parallelism", Int),
            f(2, "completions", Int),
            f(3, "activeDeadlineSeconds", Int),
            f(4, "selector", Msg("LabelSelector")),
            f(5, "manualSelector", Bool),
            f(6, "template", Msg("PodTemplateSpec")),
            f(7, "backoffLimit", Int),
            f(8, "ttlSecondsAfterFinished", Int),
            f(9, "completionMode", Str),
            f(10, "suspend", Bool),
        ]; T },
        "CronJob" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("CronJobSpec"))]; T },
        "CronJobSpec" => { const T: &[Field] = &[
            f(1, "schedule", Str),
            f(2, "startingDeadlineSeconds", Int),
            f(3, "concurrencyPolicy", Str),
            f(4, "suspend", Bool),
            f(5, "jobTemplate", Msg("JobTemplateSpec")),
            f(8, "timeZone", Str),
        ]; T },
        "JobTemplateSpec" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("JobSpec"))]; T },
        "PriorityClass" => { const T: &[Field] = &[
            f(1, "metadata", Msg("ObjectMeta")),
            f(2, "value", Int),
            f(3, "globalDefault", Bool),
            f(4, "description", Str),
            f(5, "preemptionPolicy", Str),
        ]; T },
        "ResourceQuota" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("ResourceQuotaSpec"))]; T },
        "ResourceQuotaSpec" => { const T: &[Field] = &[f(1, "hard", MapQuantity), r(2, "scopes", Str)]; T },
        "Eviction" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "deleteOptions", Msg("DeleteOptions"))]; T },
        "DeleteOptions" => { const T: &[Field] = &[
            f(1, "gracePeriodSeconds", Int),
            f(2, "preconditions", Msg("Preconditions")),
            f(3, "orphanDependents", Bool),
            f(4, "propagationPolicy", Str),
            r(5, "dryRun", Str),
        ]; T },
        "Preconditions" => { const T: &[Field] = &[f(1, "uid", Str), f(2, "resourceVersion", Str)]; T },
        "Role" | "ClusterRole" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), r(2, "rules", Msg("PolicyRule"))]; T },
        "PolicyRule" => { const T: &[Field] = &[
            r(1, "verbs", Str),
            r(2, "apiGroups", Str),
            r(3, "resources", Str),
            r(4, "resourceNames", Str),
            r(5, "nonResourceURLs", Str),
        ]; T },
        "RoleBinding" | "ClusterRoleBinding" => { const T: &[Field] = &[
            f(1, "metadata", Msg("ObjectMeta")),
            r(2, "subjects", Msg("Subject")),
            f(3, "roleRef", Msg("RoleRef")),
        ]; T },
        "Subject" => { const T: &[Field] = &[f(1, "kind", Str), f(2, "apiGroup", Str), f(3, "name", Str), f(4, "namespace", Str)]; T },
        "RoleRef" => { const T: &[Field] = &[f(1, "apiGroup", Str), f(2, "kind", Str), f(3, "name", Str)]; T },
        "PodDisruptionBudget" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("PodDisruptionBudgetSpec"))]; T },
        "PodDisruptionBudgetSpec" => { const T: &[Field] = &[
            f(1, "minAvailable", IntOrString),
            f(2, "selector", Msg("LabelSelector")),
            f(3, "maxUnavailable", IntOrString),
            f(4, "unhealthyPodEvictionPolicy", Str),
        ]; T },
        "Binding" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "target", Msg("ObjectReference"))]; T },
        "Lease" => { const T: &[Field] = &[f(1, "metadata", Msg("ObjectMeta")), f(2, "spec", Msg("LeaseSpec"))]; T },
        "LeaseSpec" => { const T: &[Field] = &[
            f(1, "holderIdentity", Str),
            f(2, "leaseDurationSeconds", Int),
            f(3, "acquireTime", Time),
            f(4, "renewTime", Time),
            f(5, "leaseTransitions", Int),
        ]; T },
        _ => { const T: &[Field] = &[]; T },
    }
}

/// A protobuf reader over one message.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn varint(&mut self) -> Result<u64, String> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = *self.bytes.get(self.at).ok_or_else(|| String::from("a varint runs past the body"))?;
            self.at += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 63 {
                return Err(String::from("a varint runs past 64 bits"));
            }
        }
    }

    fn chunk(&mut self) -> Result<&'a [u8], String> {
        let len = usize::try_from(self.varint()?).map_err(|_| String::from("a length runs past memory"))?;
        let end = self.at.checked_add(len).filter(|end| *end <= self.bytes.len());
        let end = end.ok_or_else(|| String::from("a field runs past the body"))?;
        let chunk = &self.bytes[self.at..end];
        self.at = end;
        Ok(chunk)
    }

    /// The next field: number and wire value.
    fn next(&mut self) -> Result<Option<(u32, Wire<'a>)>, String> {
        if self.at >= self.bytes.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let number = u32::try_from(key >> 3).map_err(|_| String::from("a field number runs past 32 bits"))?;
        let wire = match key & 7 {
            0 => Wire::Varint(self.varint()?),
            1 => {
                self.at += 8;
                Wire::Fixed
            }
            2 => Wire::Chunk(self.chunk()?),
            5 => {
                self.at += 4;
                Wire::Fixed
            }
            other => return Err(format!("the wire type {other} is unknown")),
        };
        Ok(Some((number, wire)))
    }
}

enum Wire<'a> {
    Varint(u64),
    Chunk(&'a [u8]),
    Fixed,
}

fn text(bytes: &[u8]) -> Value {
    Value::String(String::from_utf8_lossy(bytes).into_owned())
}

/// A two-field message (`key = 1`, `value = 2`) as its parts.
fn entry(bytes: &[u8]) -> Result<(String, &[u8]), String> {
    let mut reader = Reader { bytes, at: 0 };
    let mut key = String::new();
    let mut value: &[u8] = &[];
    while let Some((number, wire)) = reader.next()? {
        match (number, wire) {
            (1, Wire::Chunk(chunk)) => key = String::from_utf8_lossy(chunk).into_owned(),
            (2, Wire::Chunk(chunk)) => value = chunk,
            _ => {}
        }
    }
    Ok((key, value))
}

fn time(bytes: &[u8]) -> Result<Value, String> {
    let mut reader = Reader { bytes, at: 0 };
    let mut seconds: i64 = 0;
    while let Some((number, wire)) = reader.next()? {
        if let (1, Wire::Varint(value)) = (number, wire) {
            seconds = i64::from_ne_bytes(value.to_ne_bytes());
        }
    }
    let stamp = jiff::Timestamp::from_second(seconds).map_err(|_| String::from("a time runs out of range"))?;
    Ok(json!(format!("{stamp}")))
}

fn single(ty: Ty, wire: Wire<'_>) -> Result<Option<Value>, String> {
    Ok(Some(match (ty, wire) {
        (Str, Wire::Chunk(chunk)) => text(chunk),
        (Bool, Wire::Varint(value)) => json!(value != 0),
        (Int, Wire::Varint(value)) => json!(i64::from_ne_bytes(value.to_ne_bytes())),
        (Msg(name), Wire::Chunk(chunk)) => message(name, chunk)?,
        (Time, Wire::Chunk(chunk)) => time(chunk)?,
        (IntOrString, Wire::Chunk(chunk)) => {
            let mut reader = Reader { bytes: chunk, at: 0 };
            let (mut kind, mut int, mut string) = (0u64, 0i64, String::new());
            while let Some((number, wire)) = reader.next()? {
                match (number, wire) {
                    (1, Wire::Varint(value)) => kind = value,
                    (2, Wire::Varint(value)) => int = i64::from(i32::from_ne_bytes(u32::try_from(value & 0xffff_ffff).unwrap_or(0).to_ne_bytes())),
                    (3, Wire::Chunk(chunk)) => string = String::from_utf8_lossy(chunk).into_owned(),
                    _ => {}
                }
            }
            if kind == 1 { json!(string) } else { json!(int) }
        }
        _ => return Ok(None),
    }))
}

/// The fields Go keeps behind a pointer: there a zero on the wire is a
/// value the writer set. Every other scalar zero is a field the writer left
/// empty, as JSON's `omitempty` leaves it out.
const SET_ZEROS: &[&str] = &[
    "activeDeadlineSeconds",
    "automountServiceAccountToken",
    "backoffLimit",
    "blockOwnerDeletion",
    "completions",
    "controller",
    "enableServiceLinks",
    "gracePeriodSeconds",
    "immutable",
    "manualSelector",
    "parallelism",
    "priority",
    "replicas",
    "startingDeadlineSeconds",
    "suspend",
    "terminationGracePeriodSeconds",
    "tolerationSeconds",
    "ttlSecondsAfterFinished",
    "value",
];

fn empty(value: &Value) -> bool {
    match value {
        Value::String(text) => text.is_empty(),
        Value::Bool(flag) => !flag,
        Value::Number(number) => number.as_i64() == Some(0),
        _ => false,
    }
}

/// One message as a JSON object.
fn message(name: &str, bytes: &[u8]) -> Result<Value, String> {
    let fields = schema(name);
    let mut out = Map::new();
    let mut reader = Reader { bytes, at: 0 };
    while let Some((number, wire)) = reader.next()? {
        let Some(&(_, field, ty, repeated)) = fields.iter().find(|(known, ..)| *known == number) else {
            continue;
        };
        match ty {
            MapStr | MapBytes | MapQuantity => {
                let Wire::Chunk(chunk) = wire else {
                    continue;
                };
                let (key, value) = entry(chunk)?;
                let value = match ty {
                    MapStr => text(value),
                    MapBytes => json!(base64::engine::general_purpose::STANDARD.encode(value)),
                    _ => json!(entry(value)?.0),
                };
                if let Value::Object(map) = out.entry(field.to_owned()).or_insert_with(|| json!({})) {
                    map.insert(key, value);
                }
            }
            _ => {
                let Some(value) = single(ty, wire)? else {
                    continue;
                };
                if repeated {
                    if let Value::Array(items) = out.entry(field.to_owned()).or_insert_with(|| json!([])) {
                        items.push(value);
                    }
                } else if !empty(&value) || SET_ZEROS.contains(&field) {
                    out.insert(field.to_owned(), value);
                }
            }
        }
    }
    Ok(Value::Object(out))
}

/// Whether a body carries the Kubernetes protobuf envelope.
pub fn is_envelope(bytes: &[u8]) -> bool {
    bytes.starts_with(b"k8s\0")
}

/// A `k8s\0` + `runtime.Unknown` body as the JSON object it carries.
pub fn decode(bytes: &[u8]) -> Result<Value, String> {
    let body = bytes.strip_prefix(b"k8s\0").ok_or_else(|| String::from("the body lacks the k8s envelope"))?;
    let mut reader = Reader { bytes: body, at: 0 };
    let (mut api_version, mut kind, mut raw): (String, String, &[u8]) = (String::new(), String::new(), &[]);
    while let Some((number, wire)) = reader.next()? {
        match (number, wire) {
            (1, Wire::Chunk(chunk)) => {
                let mut meta = Reader { bytes: chunk, at: 0 };
                while let Some((number, wire)) = meta.next()? {
                    match (number, wire) {
                        (1, Wire::Chunk(text)) => api_version = String::from_utf8_lossy(text).into_owned(),
                        (2, Wire::Chunk(text)) => kind = String::from_utf8_lossy(text).into_owned(),
                        _ => {}
                    }
                }
            }
            (2, Wire::Chunk(chunk)) => raw = chunk,
            _ => {}
        }
    }
    if schema(&kind).is_empty() {
        return Err(format!("the protobuf body of kind {kind:?} reads through JSON only"));
    }
    let mut object = message(&kind, raw)?;
    if let Value::Object(map) = &mut object {
        map.insert("apiVersion".to_string(), Value::String(api_version));
        map.insert("kind".to_string(), Value::String(kind));
    }
    Ok(object)
}
