//! `/openapi/v3`, its group-version documents, and `/openapi/v2`.
//!
//! Every operation carries `x-kubernetes-group-version-kind` and
//! `x-kubernetes-action`, and every `patch` operation lists the
//! `fieldValidation` query parameter, so kubectl hands field checks to the
//! server. The patch operations carry zero request bodies: kubectl then
//! computes a strategic merge patch from its own types and sends a JSON merge
//! patch for the kinds it lacks, which is the patch the server merges by the
//! registry's keys.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Map, Value, json};

pub use crate::consts::openapi::V2_PROTOBUF;
use crate::{
    consts::openapi::{LIST_META, OBJECT_META, STATUS},
    registry::{Registry, Resource},
};

/// The reverse-domain prefix of a group's schema names.
fn schema_prefix(group: &str, version: &str) -> String {
    match Group::of(group) {
        Some(Group::Core) => format!("io.k8s.api.core.{version}"),
        Some(Group::ApiExtensions) => {
            format!(
                "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.{version}"
            )
        }
        None if group.ends_with(".k8s.io") => {
            let head = group.split('.').next().unwrap_or(group);
            format!("io.k8s.api.{head}.{version}")
        }
        Some(
            Group::Apps | Group::Batch | Group::Policy | Group::Autoscaling,
        ) => {
            format!("io.k8s.api.{group}.{version}")
        }
        None => {
            let mut labels: Vec<&str> = group.split('.').collect();
            labels.reverse();
            format!("{}.{version}", labels.join("."))
        }
    }
}

fn gvk(resource: &Resource) -> Value {
    json!({ "group": resource.group, "version": resource.version, "kind": resource.kind })
}

/// The operation id kubectl and client generators expect
/// (`patchCoreV1NamespacedPod`).
fn operation_id(
    action: &str,
    resource: &Resource,
    namespaced: bool,
    suffix: &str,
) -> String {
    let mut group = String::new();
    let base = if resource.group.is_empty() {
        "core"
    } else {
        resource.group.split('.').next().unwrap_or("")
    };
    let mut upper = true;
    for c in base.chars() {
        if c == '-' {
            upper = true;
            continue;
        }
        if upper {
            group.extend(c.to_uppercase());
            upper = false;
        } else {
            group.push(c);
        }
    }
    let mut version = resource.version.clone();
    if let Some(first) = version.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    let scope = if namespaced { "Namespaced" } else { "" };
    format!("{action}{group}{version}{scope}{}{suffix}", resource.kind)
}

fn query(name: &str) -> Value {
    json!({ "name": name, "in": "query", "schema": { "type": "string", "uniqueItems": true } })
}

fn path_param(name: &str) -> Value {
    json!({ "name": name, "in": "path", "required": true, "schema": { "type": "string", "uniqueItems": true } })
}

fn reply(schema: &str) -> Value {
    json!({
        "200": {
            "description": "OK",
            "content": { "application/json": { "schema": { "$ref": format!("#/components/schemas/{schema}") } } }
        }
    })
}

fn operation(
    action: &str,
    id: String,
    resource: &Resource,
    schema: &str,
    params: Vec<Value>,
) -> Value {
    let mut op = Map::new();
    op.insert("operationId".to_string(), Value::String(id));
    op.insert(
        "tags".to_string(),
        json!([resource.api_version().replace('/', "_")]),
    );
    op.insert("parameters".to_string(), Value::Array(params));
    op.insert("responses".to_string(), reply(schema));
    op.insert("x-kubernetes-action".to_string(), json!(action));
    op.insert("x-kubernetes-group-version-kind".to_string(), gvk(resource));
    Value::Object(op)
}

fn write_params() -> Vec<Value> {
    ["dryRun", "fieldManager", "fieldValidation", "pretty"]
        .into_iter()
        .map(query)
        .collect()
}

fn list_params() -> Vec<Value> {
    [
        "allowWatchBookmarks",
        "continue",
        "fieldSelector",
        "labelSelector",
        "limit",
        "pretty",
        "resourceVersion",
        "resourceVersionMatch",
        "sendInitialEvents",
        "timeoutSeconds",
        "watch",
    ]
    .into_iter()
    .map(query)
    .collect()
}

/// The paths of one resource.
fn resource_paths(resource: &Resource, paths: &mut Map<String, Value>) {
    let prefix = schema_prefix(&resource.group, &resource.version);
    let kind = format!("{prefix}.{}", resource.kind);
    let list = format!("{prefix}.{}List", resource.kind);
    let root = if resource.group.is_empty() {
        format!("/api/{}", resource.version)
    } else {
        format!("/apis/{}/{}", resource.group, resource.version)
    };
    let scoped = resource.namespaced;
    let base = if scoped {
        format!("{root}/namespaces/{{namespace}}/{}", resource.plural)
    } else {
        format!("{root}/{}", resource.plural)
    };
    let scope_params: Vec<Value> = if scoped {
        alloc::vec![path_param("namespace")]
    } else {
        Vec::new()
    };
    let mut patch_params = write_params();
    patch_params.push(query("force"));
    if resource.create_only {
        let mut item = Map::new();
        item.insert(
            "post".to_string(),
            operation(
                "post",
                operation_id("create", resource, scoped, ""),
                resource,
                &kind,
                write_params(),
            ),
        );
        item.insert("parameters".to_string(), Value::Array(scope_params));
        paths.insert(base, Value::Object(item));
        return;
    }
    let mut collection = Map::new();
    collection.insert(
        "get".to_string(),
        operation(
            "list",
            operation_id("list", resource, scoped, ""),
            resource,
            &list,
            list_params(),
        ),
    );
    collection.insert(
        "post".to_string(),
        operation(
            "post",
            operation_id("create", resource, scoped, ""),
            resource,
            &kind,
            write_params(),
        ),
    );
    let mut delete_params = list_params();
    delete_params.extend(
        ["dryRun", "gracePeriodSeconds", "propagationPolicy"]
            .into_iter()
            .map(query),
    );
    collection.insert(
        "delete".to_string(),
        operation(
            "deletecollection",
            operation_id("deleteCollection", resource, scoped, ""),
            resource,
            STATUS,
            delete_params,
        ),
    );
    collection
        .insert("parameters".to_string(), Value::Array(scope_params.clone()));
    paths.insert(base.clone(), Value::Object(collection));

    let mut item_params = scope_params;
    item_params.insert(0, path_param("name"));
    let mut item = Map::new();
    item.insert(
        "get".to_string(),
        operation(
            "get",
            operation_id("read", resource, scoped, ""),
            resource,
            &kind,
            alloc::vec![query("pretty")],
        ),
    );
    item.insert(
        "put".to_string(),
        operation(
            "put",
            operation_id("replace", resource, scoped, ""),
            resource,
            &kind,
            write_params(),
        ),
    );
    item.insert(
        "patch".to_string(),
        operation(
            "patch",
            operation_id("patch", resource, scoped, ""),
            resource,
            &kind,
            patch_params.clone(),
        ),
    );
    item.insert(
        "delete".to_string(),
        operation(
            "delete",
            operation_id("delete", resource, scoped, ""),
            resource,
            STATUS,
            [
                "dryRun",
                "gracePeriodSeconds",
                "propagationPolicy",
                "pretty",
            ]
            .into_iter()
            .map(query)
            .collect(),
        ),
    );
    item.insert("parameters".to_string(), Value::Array(item_params.clone()));
    paths.insert(format!("{base}/{{name}}"), Value::Object(item));

    if scoped {
        let mut all = Map::new();
        all.insert(
            "get".to_string(),
            operation(
                "list",
                operation_id("list", resource, false, "ForAllNamespaces"),
                resource,
                &list,
                list_params(),
            ),
        );
        paths.insert(format!("{root}/{}", resource.plural), Value::Object(all));
    }

    for sub in &resource.subresources {
        let (suffix, schema) = match Subresource::of(sub) {
            Some(Subresource::Status) => ("Status", kind.clone()),
            Some(Subresource::Scale) => {
                ("Scale", String::from("io.k8s.api.autoscaling.v1.Scale"))
            }
            None => continue,
        };
        let mut entry = Map::new();
        entry.insert(
            "get".to_string(),
            operation(
                "get",
                operation_id("read", resource, scoped, suffix),
                resource,
                &schema,
                alloc::vec![query("pretty")],
            ),
        );
        entry.insert(
            "put".to_string(),
            operation(
                "put",
                operation_id("replace", resource, scoped, suffix),
                resource,
                &schema,
                write_params(),
            ),
        );
        entry.insert(
            "patch".to_string(),
            operation(
                "patch",
                operation_id("patch", resource, scoped, suffix),
                resource,
                &schema,
                patch_params.clone(),
            ),
        );
        entry.insert(
            "parameters".to_string(),
            Value::Array(item_params.clone()),
        );
        paths.insert(format!("{base}/{{name}}/{sub}"), Value::Object(entry));
    }
}

fn meta_schemas(schemas: &mut Map<String, Value>) {
    schemas.insert(
        OBJECT_META.to_owned(),
        json!({
            "description": "ObjectMeta is metadata that all persisted resources must have.",
            "type": "object",
            "properties": {
                "annotations": { "type": "object", "additionalProperties": { "type": "string", "default": "" } },
                "creationTimestamp": { "type": "string", "format": "date-time" },
                "deletionGracePeriodSeconds": { "type": "integer", "format": "int64" },
                "deletionTimestamp": { "type": "string", "format": "date-time" },
                "finalizers": { "type": "array", "items": { "type": "string", "default": "" }, "x-kubernetes-list-type": "set", "x-kubernetes-patch-strategy": "merge" },
                "generateName": { "type": "string" },
                "generation": { "type": "integer", "format": "int64" },
                "labels": { "type": "object", "additionalProperties": { "type": "string", "default": "" } },
                "managedFields": { "type": "array", "items": { "type": "object", "x-kubernetes-preserve-unknown-fields": true } },
                "name": { "type": "string" },
                "namespace": { "type": "string" },
                "ownerReferences": { "type": "array", "items": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }, "x-kubernetes-patch-merge-key": "uid", "x-kubernetes-patch-strategy": "merge" },
                "resourceVersion": { "type": "string" },
                "selfLink": { "type": "string" },
                "uid": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        LIST_META.to_owned(),
        json!({
            "type": "object",
            "properties": {
                "continue": { "type": "string" },
                "remainingItemCount": { "type": "integer", "format": "int64" },
                "resourceVersion": { "type": "string" }
            }
        }),
    );
    schemas.insert(
        STATUS.to_owned(),
        json!({
            "type": "object",
            "properties": {
                "apiVersion": { "type": "string" },
                "code": { "type": "integer", "format": "int32" },
                "details": { "type": "object", "x-kubernetes-preserve-unknown-fields": true },
                "kind": { "type": "string" },
                "message": { "type": "string" },
                "metadata": { "$ref": format!("#/components/schemas/{LIST_META}") },
                "reason": { "type": "string" },
                "status": { "type": "string" }
            },
            "x-kubernetes-group-version-kind": [{ "group": "", "kind": "Status", "version": "v1" }]
        }),
    );
}

fn kind_schema(resource: &Resource, refs: &str) -> Value {
    json!({
        "description": format!("{} of {}.", resource.kind, resource.api_version()),
        "type": "object",
        "properties": {
            "apiVersion": { "type": "string" },
            "kind": { "type": "string" },
            "metadata": { "$ref": format!("{refs}{OBJECT_META}") },
            "spec": { "type": "object", "x-kubernetes-preserve-unknown-fields": true },
            "status": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }
        },
        "x-kubernetes-group-version-kind": [
            { "group": resource.group, "kind": resource.kind, "version": resource.version }
        ]
    })
}

fn list_schema(resource: &Resource, refs: &str, kind: &str) -> Value {
    json!({
        "type": "object",
        "required": ["items"],
        "properties": {
            "apiVersion": { "type": "string" },
            "items": { "type": "array", "items": { "$ref": format!("{refs}{kind}") } },
            "kind": { "type": "string" },
            "metadata": { "$ref": format!("{refs}{LIST_META}") }
        },
        "x-kubernetes-group-version-kind": [
            { "group": resource.group, "kind": resource.list_kind(), "version": resource.version }
        ]
    })
}

/// The path of the group-version document under `/openapi/v3/`.
pub fn group_version_path(group: &str, version: &str) -> String {
    if group.is_empty() {
        format!("api/{version}")
    } else {
        format!("apis/{group}/{version}")
    }
}

/// `/openapi/v3`.
pub fn v3_root(registry: &Registry) -> Value {
    let mut paths = Map::new();
    for (group, versions) in registry.groups() {
        for version in versions {
            let path = group_version_path(&group, &version);
            paths.insert(
                path.clone(),
                json!({ "serverRelativeURL": format!("/openapi/v3/{path}") }),
            );
        }
    }
    json!({ "paths": paths })
}

/// `/openapi/v3/api/v1` and `/openapi/v3/apis/<group>/<version>`.
pub fn v3_document(
    registry: &Registry,
    group: &str,
    version: &str,
    release: &str,
) -> Option<Value> {
    let resources = registry.of_group_version(group, version);
    if resources.is_empty() {
        return None;
    }
    let mut paths = Map::new();
    let mut schemas = Map::new();
    meta_schemas(&mut schemas);
    let refs = "#/components/schemas/";
    for resource in resources {
        resource_paths(resource, &mut paths);
        let prefix = schema_prefix(&resource.group, &resource.version);
        let kind = format!("{prefix}.{}", resource.kind);
        schemas.insert(
            format!("{prefix}.{}List", resource.kind),
            list_schema(resource, refs, &kind),
        );
        schemas.insert(kind, kind_schema(resource, refs));
    }
    if matches!(Group::of(group), Some(Group::Apps | Group::Core)) {
        schemas.insert(
            String::from("io.k8s.api.autoscaling.v1.Scale"),
            json!({
                "type": "object",
                "properties": {
                    "apiVersion": { "type": "string" },
                    "kind": { "type": "string" },
                    "metadata": { "$ref": format!("{refs}{OBJECT_META}") },
                    "spec": { "type": "object", "properties": { "replicas": { "type": "integer", "format": "int32" } } },
                    "status": { "type": "object", "x-kubernetes-preserve-unknown-fields": true }
                },
                "x-kubernetes-group-version-kind": [{ "group": "autoscaling", "kind": "Scale", "version": "v1" }]
            }),
        );
    }
    Some(json!({
        "openapi": "3.0.0",
        "info": { "title": "Kubernetes", "version": format!("v{release}") },
        "paths": paths,
        "components": { "schemas": schemas },
    }))
}

/// `/openapi/v2` as JSON.
pub fn v2_document(registry: &Registry, release: &str) -> Value {
    let mut paths = Map::new();
    let mut definitions = Map::new();
    let mut meta = Map::new();
    meta_schemas(&mut meta);
    let refs = "#/definitions/";
    for (name, mut schema) in meta {
        rewrite_refs(&mut schema);
        definitions.insert(name, schema);
    }
    for resource in &registry.resources {
        let mut v3 = Map::new();
        resource_paths(resource, &mut v3);
        for (path, mut item) in v3 {
            rewrite_refs(&mut item);
            to_v2_params(&mut item);
            paths.insert(path, item);
        }
        let prefix = schema_prefix(&resource.group, &resource.version);
        let kind = format!("{prefix}.{}", resource.kind);
        definitions.insert(
            format!("{prefix}.{}List", resource.kind),
            list_schema(resource, refs, &kind),
        );
        definitions.insert(kind, kind_schema(resource, refs));
    }
    json!({
        "swagger": "2.0",
        "info": { "title": "Kubernetes", "version": format!("v{release}") },
        "paths": paths,
        "definitions": definitions,
    })
}

/// Points `$ref`s of the v3 form at `#/definitions/`.
fn rewrite_refs(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get_mut("$ref")
                && let Some(name) =
                    reference.strip_prefix("#/components/schemas/")
            {
                *reference = format!("#/definitions/{name}");
            }
            if let Some(Value::Object(content)) = map.remove("content")
                && let Some(schema) = content
                    .get("application/json")
                    .and_then(|media| media.get("schema"))
            {
                map.insert("schema".to_owned(), schema.clone());
            }
            for (_, child) in map.iter_mut() {
                rewrite_refs(child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(rewrite_refs),
        _ => {}
    }
}

/// Moves `schema.type` of v3 parameters up to the v2 position.
fn to_v2_params(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if map.contains_key("in")
                && let Some(Value::Object(schema)) = map.remove("schema")
            {
                for (key, value) in schema {
                    map.insert(key, value);
                }
            }
            for (_, child) in map.iter_mut() {
                to_v2_params(child);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(to_v2_params),
        _ => {}
    }
}

fn varint(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let low = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

fn field(out: &mut Vec<u8>, number: u8, bytes: &[u8]) {
    out.push(number << 3 | 2);
    varint(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// `/openapi/v2` as the gnostic `openapi_v2.Document` protobuf: the
/// `swagger` and `info` fields. Its zero definitions tell kubectl to leave
/// field checks to the server, which the v3 documents announce through
/// `fieldValidation`.
pub fn v2_protobuf(release: &str) -> Vec<u8> {
    let mut info = Vec::new();
    field(&mut info, 1, b"Kubernetes");
    field(&mut info, 2, format!("v{release}").as_bytes());
    let mut document = Vec::new();
    field(&mut document, 1, b"2.0");
    field(&mut document, 2, &info);
    document
}

/// An API group whose schema names follow the Kubernetes API packages.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Group {
    Core,
    ApiExtensions,
    Apps,
    Batch,
    Policy,
    Autoscaling,
}

impl Group {
    /// The group `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "" => Some(Self::Core),
            "apiextensions.k8s.io" => Some(Self::ApiExtensions),
            "apps" => Some(Self::Apps),
            "batch" => Some(Self::Batch),
            "policy" => Some(Self::Policy),
            "autoscaling" => Some(Self::Autoscaling),
            _ => None,
        }
    }
}

/// A subresource the document describes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Subresource {
    Status,
    Scale,
}

impl Subresource {
    /// The subresource a path segment names.
    fn of(sub: &str) -> Option<Self> {
        match sub {
            "status" => Some(Self::Status),
            "scale" => Some(Self::Scale),
            _ => None,
        }
    }
}
