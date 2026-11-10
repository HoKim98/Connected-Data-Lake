//! Paths into JSON objects and the fields every Kubernetes object carries.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Map, Value};

/// The value at a field path.
pub fn at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cursor = value;
    for field in path {
        cursor = cursor.as_object()?.get(*field)?;
    }
    Some(cursor)
}

/// The value at a field path, mutable.
pub fn at_mut<'a>(
    value: &'a mut Value,
    path: &[&str],
) -> Option<&'a mut Value> {
    let mut cursor = value;
    for field in path {
        cursor = cursor.as_object_mut()?.get_mut(*field)?;
    }
    Some(cursor)
}

/// The string at a field path.
pub fn str_at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    at(value, path)?.as_str()
}

/// The string at a field path, or the empty string.
pub fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    str_at(value, path).unwrap_or_default()
}

/// The integer at a field path.
pub fn int_at(value: &Value, path: &[&str]) -> Option<i64> {
    let value = at(value, path)?;
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

/// The boolean at a field path.
pub fn bool_at(value: &Value, path: &[&str]) -> Option<bool> {
    at(value, path)?.as_bool()
}

/// The array at a field path, or an empty slice.
pub fn list<'a>(value: &'a Value, path: &[&str]) -> &'a [Value] {
    match at(value, path) {
        Some(Value::Array(items)) => items,
        _ => &[],
    }
}

/// The object at a field path, created on the way when absent.
pub fn object_mut<'a>(
    value: &'a mut Value,
    path: &[&str],
) -> &'a mut Map<String, Value> {
    let mut cursor = value;
    for field in path {
        if !cursor.is_object() {
            *cursor = Value::Object(Map::new());
        }
        let Value::Object(map) = cursor else {
            unreachable!("the cursor holds an object")
        };
        cursor = map
            .entry(field.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if !cursor.is_object() {
        *cursor = Value::Object(Map::new());
    }
    match cursor {
        Value::Object(map) => map,
        _ => unreachable!("the cursor holds an object"),
    }
}

/// Places a value at a field path.
pub fn set(value: &mut Value, path: &[&str], field: Value) {
    let Some((last, parents)) = path.split_last() else {
        *value = field;
        return;
    };
    object_mut(value, parents).insert(last.to_string(), field);
}

/// Takes the value at a field path out.
pub fn remove(value: &mut Value, path: &[&str]) -> Option<Value> {
    let (last, parents) = path.split_last()?;
    at_mut(value, parents)?.as_object_mut()?.remove(*last)
}

/// `metadata.name`.
pub fn name(object: &Value) -> &str {
    text(object, &["metadata", "name"])
}

/// `metadata.namespace`.
pub fn namespace(object: &Value) -> &str {
    text(object, &["metadata", "namespace"])
}

/// `metadata.uid`.
pub fn uid(object: &Value) -> &str {
    text(object, &["metadata", "uid"])
}

/// The labels of an object.
pub fn labels(object: &Value) -> Option<&Map<String, Value>> {
    at(object, &["metadata", "labels"])?.as_object()
}

/// One label of an object.
pub fn label<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    labels(object)?.get(key)?.as_str()
}

/// One annotation of an object.
pub fn annotation<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    at(object, &["metadata", "annotations", key])?.as_str()
}

/// Sets one annotation.
pub fn annotate(object: &mut Value, key: &str, value: &str) {
    object_mut(object, &["metadata", "annotations"])
        .insert(key.to_string(), Value::String(value.to_string()));
}

/// Whether an object carries `metadata.deletionTimestamp`.
pub fn deleting(object: &Value) -> bool {
    at(object, &["metadata", "deletionTimestamp"]).is_some_and(|t| !t.is_null())
}

/// The finalizers of an object.
pub fn finalizers(object: &Value) -> Vec<String> {
    list(object, &["metadata", "finalizers"])
        .iter()
        .filter_map(|item| item.as_str().map(ToString::to_string))
        .collect()
}

/// Replaces the finalizers of an object.
pub fn set_finalizers(object: &mut Value, finalizers: &[String]) {
    let meta = object_mut(object, &["metadata"]);
    if finalizers.is_empty() {
        meta.remove("finalizers");
    } else {
        meta.insert(
            "finalizers".to_string(),
            Value::Array(
                finalizers.iter().cloned().map(Value::String).collect(),
            ),
        );
    }
}

/// The condition of one type in `status.conditions`.
pub fn condition<'a>(object: &'a Value, kind: &str) -> Option<&'a Value> {
    list(object, &["status", "conditions"])
        .iter()
        .find(|condition| text(condition, &["type"]) == kind)
}

/// Sets one condition in `status.conditions`, keeping its transition time
/// while its status holds.
pub fn set_condition(
    object: &mut Value,
    kind: &str,
    status: &str,
    reason: &str,
    message: &str,
    now: &str,
) {
    let previous = condition(object, kind).cloned();
    let transition = match &previous {
        Some(previous) if text(previous, &["status"]) == status => {
            str_at(previous, &["lastTransitionTime"])
                .unwrap_or(now)
                .to_string()
        }
        _ => now.to_string(),
    };
    let mut entry = Map::new();
    entry.insert("type".to_string(), Value::String(kind.to_string()));
    entry.insert("status".to_string(), Value::String(status.to_string()));
    if !reason.is_empty() {
        entry.insert("reason".to_string(), Value::String(reason.to_string()));
    }
    if !message.is_empty() {
        entry.insert("message".to_string(), Value::String(message.to_string()));
    }
    entry.insert("lastTransitionTime".to_string(), Value::String(transition));
    if let Some(previous) = &previous
        && let Some(probe) = str_at(previous, &["lastProbeTime"])
    {
        entry.insert(
            "lastProbeTime".to_string(),
            Value::String(probe.to_string()),
        );
    }
    let status_map = object_mut(object, &["status"]);
    let conditions = status_map
        .entry("conditions".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !conditions.is_array() {
        *conditions = Value::Array(Vec::new());
    }
    if let Value::Array(items) = conditions {
        match items.iter_mut().find(|item| text(item, &["type"]) == kind) {
            Some(item) => *item = Value::Object(entry),
            None => items.push(Value::Object(entry)),
        }
    }
}

/// The owner references of an object.
pub fn owners(object: &Value) -> &[Value] {
    list(object, &["metadata", "ownerReferences"])
}

/// The controller owner reference of an object.
pub fn controller(object: &Value) -> Option<&Value> {
    owners(object)
        .iter()
        .find(|owner| bool_at(owner, &["controller"]) == Some(true))
}

/// An owner reference pointing at `owner`.
pub fn owner_reference(owner: &Value, controller: bool) -> Value {
    let mut entry = Map::new();
    entry.insert(
        "apiVersion".to_string(),
        Value::String(text(owner, &["apiVersion"]).to_string()),
    );
    entry.insert(
        "kind".to_string(),
        Value::String(text(owner, &["kind"]).to_string()),
    );
    entry.insert("name".to_string(), Value::String(name(owner).to_string()));
    entry.insert("uid".to_string(), Value::String(uid(owner).to_string()));
    if controller {
        entry.insert("controller".to_string(), Value::Bool(true));
        entry.insert("blockOwnerDeletion".to_string(), Value::Bool(true));
    }
    Value::Object(entry)
}

/// A string value.
pub fn string(text: &str) -> Value {
    Value::String(text.to_string())
}

/// Renders a scalar for a selector or a table cell.
pub fn scalar(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Encodes a value as JSON bytes.
pub fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// The `status` of a condition.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ConditionStatus {
    True,
    False,
}

impl ConditionStatus {
    /// The text of the status.
    pub const fn name(self) -> &'static str {
        match self {
            Self::True => "True",
            Self::False => "False",
        }
    }
}

/// A finalizer the garbage collector acts on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Finalizer {
    Orphan,
    ForegroundDeletion,
}

impl Finalizer {
    /// The text of the finalizer.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Orphan => "orphan",
            Self::ForegroundDeletion => "foregroundDeletion",
        }
    }
}

/// A kind of the core group the API serves with its own rules.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Namespace,
    Pod,
}

impl Kind {
    /// The text of the kind.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::Pod => "Pod",
        }
    }
}

/// The `phase` of a volume, a claim or a lease.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Pending,
    Bound,
    Released,
}

impl Phase {
    /// The text of the phase.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Bound => "Bound",
            Self::Released => "Released",
        }
    }
}

/// The `phase` of a pod.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PodPhase {
    Pending,
    Running,
    Succeeded,
    Failed,
}

impl PodPhase {
    /// The text of the phase.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Running => "Running",
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
        }
    }
}

/// The `restartPolicy` of a pod; an empty or unknown text reads `Always`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RestartPolicy {
    Always,
    OnFailure,
    Never,
}

impl RestartPolicy {
    /// The policy of a `restartPolicy` text.
    pub fn of(text: &str) -> Self {
        match text {
            "OnFailure" => Self::OnFailure,
            "Never" => Self::Never,
            _ => Self::Always,
        }
    }
}
