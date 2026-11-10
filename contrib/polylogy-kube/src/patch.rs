//! The four patch types the API takes.
//!
//! - `application/merge-patch+json`: RFC 7386.
//! - `application/json-patch+json`: RFC 6902 `add`, `remove`, `replace`, `move`
//!   and `copy`.
//! - `application/strategic-merge-patch+json`: lists merge by the keys
//!   [`registry::list_rule`] names, with the `$patch`, `$retainKeys`,
//!   `$deleteFromPrimitiveList/` and `$setElementOrder/` directives.
//! - `application/apply-patch+yaml` (server-side apply in its JSON form): the
//!   applied configuration merges into the live object by the strategic rules.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use serde_json::{Map, Value};

use crate::registry::{self, ListRule};

/// The patch type of a request's `Content-Type`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PatchType {
    Merge,
    Json,
    Strategic,
    Apply,
}

impl PatchType {
    /// The patch type of a media type.
    pub fn of(content_type: &str) -> Option<Self> {
        let media = content_type.split(';').next().unwrap_or_default().trim();
        match media {
            "application/merge-patch+json" => Some(Self::Merge),
            "application/json-patch+json" => Some(Self::Json),
            "application/strategic-merge-patch+json" => Some(Self::Strategic),
            "application/apply-patch+yaml" | "application/apply-patch+cbor" => {
                Some(Self::Apply)
            }
            _ => None,
        }
    }
}

/// An RFC 6902 operation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Operation {
    Add,
    Remove,
    Replace,
    Move,
    Copy,
}

impl Operation {
    /// The operation of an `op` member.
    fn of(op: &str) -> Option<Self> {
        match op {
            "add" => Some(Self::Add),
            "remove" => Some(Self::Remove),
            "replace" => Some(Self::Replace),
            "move" => Some(Self::Move),
            "copy" => Some(Self::Copy),
            _ => None,
        }
    }
}

/// Applies a patch to an object of `group`/`kind`.
pub fn apply(
    kind: PatchType,
    group: &str,
    object_kind: &str,
    target: &mut Value,
    patch: &Value,
) -> Result<(), String> {
    match kind {
        PatchType::Merge => {
            merge(target, patch);
            Ok(())
        }
        PatchType::Json => json_patch(target, patch),
        PatchType::Strategic | PatchType::Apply => {
            let Value::Object(patch) = patch else {
                return Err(String::from(
                    "a strategic merge patch is a JSON object",
                ));
            };
            if !target.is_object() {
                *target = Value::Object(Map::new());
            }
            let Value::Object(map) = target else {
                unreachable!("the target holds an object")
            };
            let mut path = Vec::new();
            strategic_map(group, object_kind, &mut path, map, patch);
            Ok(())
        }
    }
}

/// RFC 7386 merge.
pub fn merge(target: &mut Value, patch: &Value) {
    let Value::Object(patch) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let Value::Object(map) = target else {
        unreachable!("the target holds an object")
    };
    for (key, value) in patch {
        if value.is_null() {
            map.remove(key);
        } else {
            merge(map.entry(key.clone()).or_insert(Value::Null), value);
        }
    }
}

/// Splits an RFC 6901 pointer into unescaped tokens.
fn pointer(text: &str) -> Result<Vec<String>, String> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = text.strip_prefix('/') else {
        return Err(format!("the path {text:?} starts without a slash"));
    };
    Ok(rest
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect())
}

/// The parent container of a pointer and its last token.
fn parent<'a>(
    target: &'a mut Value,
    tokens: &[String],
) -> Result<(&'a mut Value, String), String> {
    let Some((last, parents)) = tokens.split_last() else {
        return Err(String::from("the operation names the whole document"));
    };
    let mut cursor = target;
    for token in parents {
        cursor = match cursor {
            Value::Object(map) => map.get_mut(token).ok_or_else(|| {
                format!("the path segment {token:?} is absent")
            })?,
            Value::Array(items) => {
                let index: usize = token
                    .parse()
                    .map_err(|_| format!("the index {token:?} is no number"))?;
                items.get_mut(index).ok_or_else(|| {
                    format!("the index {index} is out of range")
                })?
            }
            _ => {
                return Err(format!(
                    "the path segment {token:?} crosses a scalar"
                ));
            }
        };
    }
    Ok((cursor, last.clone()))
}

fn take(target: &mut Value, tokens: &[String]) -> Result<Value, String> {
    let (container, last) = parent(target, tokens)?;
    match container {
        Value::Object(map) => map
            .remove(&last)
            .ok_or_else(|| format!("the member {last:?} is absent")),
        Value::Array(items) => {
            let index: usize = last
                .parse()
                .map_err(|_| format!("the index {last:?} is no number"))?;
            if index < items.len() {
                Ok(items.remove(index))
            } else {
                Err(format!("the index {index} is out of range"))
            }
        }
        _ => Err(String::from("the container is a scalar")),
    }
}

fn put(
    target: &mut Value,
    tokens: &[String],
    value: Value,
    replace: bool,
) -> Result<(), String> {
    if tokens.is_empty() {
        *target = value;
        return Ok(());
    }
    let (container, last) = parent(target, tokens)?;
    match container {
        Value::Object(map) => {
            if replace && !map.contains_key(&last) {
                return Err(format!("the member {last:?} is absent"));
            }
            map.insert(last, value);
            Ok(())
        }
        Value::Array(items) => {
            if last == "-" && !replace {
                items.push(value);
                return Ok(());
            }
            let index: usize = last
                .parse()
                .map_err(|_| format!("the index {last:?} is no number"))?;
            if replace {
                let slot = items.get_mut(index).ok_or_else(|| {
                    format!("the index {index} is out of range")
                })?;
                *slot = value;
            } else if index <= items.len() {
                items.insert(index, value);
            } else {
                return Err(format!("the index {index} is out of range"));
            }
            Ok(())
        }
        _ => Err(String::from("the container is a scalar")),
    }
}

fn lookup<'a>(
    target: &'a Value,
    tokens: &[String],
) -> Result<&'a Value, String> {
    let mut cursor = target;
    for token in tokens {
        cursor = match cursor {
            Value::Object(map) => map
                .get(token)
                .ok_or_else(|| format!("the member {token:?} is absent"))?,
            Value::Array(items) => {
                let index: usize = token
                    .parse()
                    .map_err(|_| format!("the index {token:?} is no number"))?;
                items.get(index).ok_or_else(|| {
                    format!("the index {index} is out of range")
                })?
            }
            _ => {
                return Err(format!(
                    "the path segment {token:?} crosses a scalar"
                ));
            }
        };
    }
    Ok(cursor)
}

/// RFC 6902.
pub fn json_patch(target: &mut Value, patch: &Value) -> Result<(), String> {
    let Value::Array(operations) = patch else {
        return Err(String::from("a JSON patch is a JSON array"));
    };
    let mut work = target.clone();
    for operation in operations {
        let op = operation
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let path = pointer(
            operation
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        let Some(op) = Operation::of(op) else {
            return Err(format!(
                "the operation {op:?} lies outside add, remove, replace, move and copy"
            ));
        };
        match op {
            Operation::Add => {
                let value =
                    operation.get("value").cloned().unwrap_or(Value::Null);
                put(&mut work, &path, value, false)?;
            }
            Operation::Remove => {
                take(&mut work, &path)?;
            }
            Operation::Replace => {
                let value =
                    operation.get("value").cloned().unwrap_or(Value::Null);
                put(&mut work, &path, value, true)?;
            }
            Operation::Move => {
                let from = pointer(
                    operation
                        .get("from")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                )?;
                let value = take(&mut work, &from)?;
                put(&mut work, &path, value, false)?;
            }
            Operation::Copy => {
                let from = pointer(
                    operation
                        .get("from")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                )?;
                let value = lookup(&work, &from)?.clone();
                put(&mut work, &path, value, false)?;
            }
        }
    }
    *target = work;
    Ok(())
}

/// Whether a key is a strategic merge directive.
fn directive(key: &str) -> bool {
    key.starts_with('$')
}

/// A patch value with its directives stripped, as a new value takes it.
fn clean(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, value)| !directive(key) && !value.is_null())
                .map(|(key, value)| (key.clone(), clean(value)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .filter(|item| {
                    item.get("$patch").and_then(Value::as_str) != Some("delete")
                })
                .map(clean)
                .collect(),
        ),
        other => other.clone(),
    }
}

fn strategic_map(
    group: &str,
    kind: &str,
    path: &mut Vec<String>,
    target: &mut Map<String, Value>,
    patch: &Map<String, Value>,
) {
    if patch.get("$patch").and_then(Value::as_str) == Some("replace") {
        if let Value::Object(map) = clean(&Value::Object(patch.clone())) {
            *target = map;
        }
        return;
    }
    for (key, value) in patch {
        if let Some(field) = key.strip_prefix("$deleteFromPrimitiveList/") {
            if let (Some(Value::Array(items)), Value::Array(gone)) =
                (target.get_mut(field), value)
            {
                items.retain(|item| !gone.contains(item));
            }
            continue;
        }
        if directive(key) {
            continue;
        }
        if value.is_null() {
            target.remove(key);
            continue;
        }
        path.push(key.clone());
        match value {
            Value::Object(sub) => {
                if sub.get("$patch").and_then(Value::as_str) == Some("delete") {
                    target.remove(key);
                } else {
                    let slot = target.entry(key.clone()).or_insert(Value::Null);
                    if let Value::Object(slot) = slot {
                        strategic_map(group, kind, path, slot, sub);
                    } else {
                        *slot = clean(value);
                    }
                }
            }
            Value::Array(items) => {
                let fields: Vec<&str> =
                    path.iter().map(String::as_str).collect();
                let rule = registry::list_rule(group, kind, &fields);
                let slot = target
                    .entry(key.clone())
                    .or_insert(Value::Array(Vec::new()));
                if !slot.is_array() {
                    *slot = Value::Array(Vec::new());
                }
                if let Value::Array(list) = slot {
                    strategic_list(group, kind, path, rule, list, items);
                }
            }
            scalar => {
                target.insert(key.clone(), scalar.clone());
            }
        }
        path.pop();
    }
    if let Some(Value::Array(retain)) = patch.get("$retainKeys") {
        let keep: Vec<&str> = retain.iter().filter_map(Value::as_str).collect();
        target.retain(|key, _| keep.contains(&key.as_str()));
    }
}

fn strategic_list(
    group: &str,
    kind: &str,
    path: &mut Vec<String>,
    rule: ListRule,
    target: &mut Vec<Value>,
    patch: &[Value],
) {
    let replace_all = patch.iter().any(|item| {
        item.get("$patch").and_then(Value::as_str) == Some("replace")
    });
    match rule {
        _ if replace_all => {
            *target = patch
                .iter()
                .filter(|item| item.get("$patch").is_none())
                .map(clean)
                .collect();
        }
        ListRule::Replace => {
            *target = patch.iter().map(clean).collect();
        }
        ListRule::Set => {
            for item in patch {
                if !target.contains(item) {
                    target.push(item.clone());
                }
            }
        }
        ListRule::Key(merge_key) => {
            for item in patch {
                let Value::Object(fields) = item else {
                    if !target.contains(item) {
                        target.push(item.clone());
                    }
                    continue;
                };
                let id = fields.get(merge_key);
                let position = id.and_then(|id| {
                    target
                        .iter()
                        .position(|known| known.get(merge_key) == Some(id))
                });
                match (fields.get("$patch").and_then(Value::as_str), position) {
                    (Some("delete"), Some(position)) => {
                        target.remove(position);
                    }
                    (Some("delete"), None) => {}
                    (_, Some(position)) => {
                        if let Value::Object(known) = &mut target[position] {
                            strategic_map(group, kind, path, known, fields);
                        }
                    }
                    (_, None) => target.push(clean(item)),
                }
            }
        }
    }
}

/// Puts back the `metadata` fields only the API writes after a client's
/// write replaced or patched them.
pub fn keep_server_fields(before: &Value, after: &mut Value) {
    for field in [
        "uid",
        "creationTimestamp",
        "generation",
        "deletionTimestamp",
        "deletionGracePeriodSeconds",
    ] {
        let previous = before
            .get("metadata")
            .and_then(|meta| meta.get(field))
            .cloned();
        if let Some(Value::Object(meta)) = after.get_mut("metadata") {
            match previous {
                Some(value) => {
                    meta.insert(field.to_owned(), value);
                }
                None => {
                    meta.remove(field);
                }
            }
        }
    }
}
