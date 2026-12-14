//! The REST surface: the request model, the path router and the verbs.
//!
//! [`handle`] answers one request against the store: discovery and OpenAPI
//! from the registry, reads under a read lock, writes under an exclusive
//! lock followed by one [`control::reconcile`] pass, and watches and logs as
//! streams the HTTP layer drives after the lock is gone.

use alloc::{
    borrow::ToOwned,
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use base64::Engine as _;
use serde_json::{Map, Value, json};

use crate::{
    clock::{self, Instant},
    control, defaults, discovery, json, openapi,
    patch::{self, PatchType},
    proto,
    registry::{Registry, Resource},
    select::Selector,
    settings::Settings,
    status::{self, ApiError, ApiResult},
    store::{self, Store},
    table::{self, Form, Include},
    watch::Watch,
};

/// The HTTP method of a request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
    Other,
}

impl Method {
    pub fn of(text: &str) -> Self {
        match text {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "OPTIONS" => Self::Options,
            _ => Self::Other,
        }
    }
}

/// The decoded query string.
#[derive(Clone, Debug, Default)]
pub struct Query {
    pairs: Vec<(String, String)>,
}

impl Query {
    /// Decodes `a=b&c=d` with percent escapes and `+` for spaces.
    pub fn parse(text: &str) -> Self {
        let pairs = text
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                (decode(key), decode(value))
            })
            .collect();
        Self { pairs }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(found, _)| found == key)
            .map(|(_, value)| value.as_str())
    }

    /// A boolean flag (`true` or `1`).
    pub fn flag(&self, key: &str) -> bool {
        matches!(self.get(key), Some("true" | "1"))
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        self.get(key)?.parse().ok()
    }
}

/// Decodes percent escapes.
pub fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = hex(bytes[index + 1]);
                let low = hex(bytes[index + 2]);
                match (high, low) {
                    (Some(high), Some(low)) => {
                        out.push(high << 4 | low);
                        index += 3;
                    }
                    _ => {
                        out.push(b'%');
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

const fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// One request.
#[derive(Clone, Debug)]
pub struct Request {
    pub method: Method,
    pub path: String,
    pub query: Query,
    pub accept: String,
    pub content_type: String,
    pub host: String,
    pub body: Vec<u8>,
}

/// The container output a `pods/log` request reads.
#[derive(Clone, Debug)]
pub struct Log {
    /// Output files, read in order.
    pub files: Vec<String>,
    pub follow: bool,
    pub tail_lines: Option<usize>,
    pub limit_bytes: Option<usize>,
    pub poll_ms: u64,
    /// The pod key; a followed log ends when the pod is gone.
    pub store_dir: String,
    pub pod_key: String,
}

/// The answer to one request.
pub enum Reply {
    Body {
        code: u16,
        content_type: String,
        body: Vec<u8>,
    },
    Watch(Box<Watch>),
    Log(Log),
}

impl Reply {
    pub fn json(code: u16, value: &Value) -> Self {
        Self::Body {
            code,
            content_type: String::from("application/json"),
            body: json::bytes(value),
        }
    }

    pub fn typed(code: u16, content_type: &str, value: &Value) -> Self {
        Self::Body {
            code,
            content_type: content_type.to_owned(),
            body: json::bytes(value),
        }
    }

    pub fn text(code: u16, text: &str) -> Self {
        Self::Body {
            code,
            content_type: String::from("text/plain; charset=utf-8"),
            body: text.as_bytes().to_vec(),
        }
    }
}

/// The settings and the instant one request runs with.
#[derive(Copy, Clone)]
pub struct Ctx<'a> {
    pub settings: &'a Settings,
    pub now: Instant,
}

/// Whether a path belongs to the Kubernetes API.
pub fn owns(path: &str) -> bool {
    let first = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    matches!(
        first,
        "api" | "apis" | "version" | "healthz" | "livez" | "readyz" | "openapi"
    )
}

/// Answers one request.
pub async fn handle(settings: &Settings, request: &Request) -> Reply {
    let now = match Instant::now().await {
        Ok(now) => now,
        Err(error) => return Reply::json(500, &ApiError::from(error).status()),
    };
    let mut resolved;
    let settings = if settings.needs_host_defaults() {
        resolved = settings.clone();
        resolved.resolve_host_defaults().await;
        &resolved
    } else {
        settings
    };
    let ctx = Ctx { settings, now };
    match route(ctx, request).await {
        Ok(reply) => reply,
        Err(error) => Reply::json(error.code, &error.status()),
    }
}

/// Loads the store; a fresh store takes the bootstrap objects first.
pub async fn open(ctx: Ctx<'_>, exclusive: bool) -> ApiResult<Store> {
    let store = Store::open(ctx.settings, exclusive).await?;
    if store.seq != 0 {
        return Ok(store);
    }
    let mut store = if exclusive {
        store
    } else {
        store.release().await?;
        Store::open(ctx.settings, true).await?
    };
    if store.seq == 0 {
        let registry = Registry::builtin();
        for (plural, mut object) in
            defaults::bootstrap(&ctx.settings.kube.local_provisioner)
        {
            let group = match plural {
                "runtimeclasses" => "node.k8s.io",
                "storageclasses" => "storage.k8s.io",
                _ => "",
            };
            let Some(resource) = registry
                .resources
                .iter()
                .find(|r| r.group == group && r.plural == plural)
            else {
                continue;
            };
            defaults::metadata(resource, &mut object, None, ctx.now).await?;
            defaults::on_create(
                resource,
                &mut object,
                &store,
                &ctx.settings.kube,
                ctx.now,
            );
            let key = store::key(&resource.storage(), "", json::name(&object));
            store.put(&key, object);
        }
        if exclusive {
            return Ok(store);
        }
        store.commit().await?;
    } else if exclusive {
        return Ok(store);
    } else {
        store.release().await?;
    }
    Ok(Store::open(ctx.settings, false).await?)
}

async fn route(ctx: Ctx<'_>, request: &Request) -> ApiResult<Reply> {
    let path = request.path.trim_matches('/');
    let segments: Vec<&str> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    };
    let release = ctx.settings.kube.version();
    match segments.as_slice() {
        [] => Ok(Reply::json(
            200,
            &json!({ "paths": ["/api", "/api/v1", "/apis", "/healthz", "/livez", "/openapi/v2", "/openapi/v3", "/readyz", "/version"] }),
        )),
        ["version"] => Ok(Reply::json(200, &discovery::version(release).await)),
        ["healthz" | "livez" | "readyz", ..] => Ok(Reply::text(200, "ok")),
        ["api"] => {
            let registry = Registry::builtin();
            match discovery::aggregated(&request.accept) {
                Some(media) => Ok(Reply::typed(
                    200,
                    media,
                    &discovery::aggregated_document(&registry, true, media),
                )),
                None => Ok(Reply::json(
                    200,
                    &discovery::core_versions(&request.host),
                )),
            }
        }
        ["apis"] => {
            let registry = registry(ctx).await?;
            match discovery::aggregated(&request.accept) {
                Some(media) => Ok(Reply::typed(
                    200,
                    media,
                    &discovery::aggregated_document(&registry, false, media),
                )),
                None => Ok(Reply::json(200, &discovery::groups(&registry))),
            }
        }
        ["apis", group] => {
            let registry = registry(ctx).await?;
            discovery::group(&registry, group)
                .map(|value| Reply::json(200, &value))
                .ok_or_else(|| {
                    ApiError::new(
                        404,
                        "NotFound",
                        format!("the server holds no group {group:?}"),
                    )
                })
        }
        ["openapi", "v2"] => {
            let accept = request.accept.as_str();
            let json_ok = accept.is_empty()
                || accept.split(',').any(|media| {
                    let media = media.trim();
                    media.starts_with("application/json")
                        || media.starts_with("*/*")
                });
            if !json_ok && accept.contains("protobuf") {
                return Ok(Reply::Body {
                    code: 200,
                    content_type: String::from(openapi::V2_PROTOBUF),
                    body: openapi::v2_protobuf(release),
                });
            }
            if !json_ok {
                return Err(ApiError::new(
                    406,
                    "NotAcceptable",
                    "the OpenAPI v2 document is served as application/json and as protobuf",
                ));
            }
            let registry = registry(ctx).await?;
            Ok(Reply::json(200, &openapi::v2_document(&registry, release)))
        }
        ["openapi", "v3"] => {
            let registry = registry(ctx).await?;
            Ok(Reply::json(200, &openapi::v3_root(&registry)))
        }
        ["openapi", "v3", "api", version] => {
            let registry = registry(ctx).await?;
            openapi::v3_document(&registry, "", version, release)
                .map(|value| Reply::json(200, &value))
                .ok_or_else(|| {
                    ApiError::new(
                        404,
                        "NotFound",
                        "the group version holds no resources",
                    )
                })
        }
        ["openapi", "v3", "apis", group, version] => {
            let registry = registry(ctx).await?;
            openapi::v3_document(&registry, group, version, release)
                .map(|value| Reply::json(200, &value))
                .ok_or_else(|| {
                    ApiError::new(
                        404,
                        "NotFound",
                        "the group version holds no resources",
                    )
                })
        }
        ["api", version, rest @ ..] => {
            resource_request(ctx, request, "", version, rest).await
        }
        ["apis", group, version, rest @ ..] => {
            resource_request(ctx, request, group, version, rest).await
        }
        _ => Err(ApiError::new(
            404,
            "NotFound",
            format!("the server serves no path /{path}"),
        )),
    }
}

/// The registry with the custom resources of the store.
async fn registry(ctx: Ctx<'_>) -> ApiResult<Registry> {
    let store = open(ctx, false).await?;
    let registry = Registry::of(&store);
    store.release().await?;
    Ok(registry)
}

/// The resource, namespace, name and subresource a path names.
#[derive(Clone, Debug)]
pub struct Target {
    pub resource: Resource,
    pub namespace: Option<String>,
    pub name: Option<String>,
    pub sub: Option<String>,
}

fn target(
    registry: &Registry,
    group: &str,
    version: &str,
    rest: &[&str],
) -> ApiResult<Target> {
    let missing = |plural: &str| {
        ApiError::new(
            404,
            "NotFound",
            format!(
                "the server lacks the requested resource {plural:?} in {}",
                if group.is_empty() {
                    version.to_owned()
                } else {
                    format!("{group}/{version}")
                }
            ),
        )
    };
    if let ["namespaces", namespace, plural, tail @ ..] = rest
        && let Some(resource) = registry
            .find(group, version, plural)
            .filter(|r| r.namespaced)
    {
        if tail.len() > 2 {
            return Err(missing(plural));
        }
        return Ok(Target {
            resource: resource.clone(),
            namespace: Some((*namespace).to_owned()),
            name: tail.first().map(|name| (*name).to_owned()),
            sub: tail.get(1).map(|sub| (*sub).to_owned()),
        });
    }
    let [plural, tail @ ..] = rest else {
        return Err(missing(""));
    };
    let resource = registry
        .find(group, version, plural)
        .ok_or_else(|| missing(plural))?;
    if tail.len() > 2 {
        return Err(missing(plural));
    }
    Ok(Target {
        resource: resource.clone(),
        namespace: None,
        name: tail.first().map(|name| (*name).to_owned()),
        sub: tail.get(1).map(|sub| (*sub).to_owned()),
    })
}

async fn resource_request(
    ctx: Ctx<'_>,
    request: &Request,
    group: &str,
    version: &str,
    rest: &[&str],
) -> ApiResult<Reply> {
    if rest.is_empty() {
        let registry = registry(ctx).await?;
        return discovery::resources(&registry, group, version)
            .map(|value| Reply::json(200, &value))
            .ok_or_else(|| {
                ApiError::new(
                    404,
                    "NotFound",
                    "the group version holds no resources",
                )
            });
    }
    let reads = matches!(request.method, Method::Get | Method::Head);
    let mut store = open(ctx, !reads).await?;
    let registry = Registry::of(&store);
    let target = match target(&registry, group, version, rest) {
        Ok(target) => target,
        Err(error) => {
            store.release().await?;
            return Err(error);
        }
    };
    if let Some(sub) = &target.sub
        && !target.resource.has(sub)
    {
        store.release().await?;
        return Err(ApiError::new(
            404,
            "NotFound",
            format!(
                "the resource {} has no subresource {sub}",
                target.resource.plural
            ),
        ));
    }
    if reads {
        let result = read(ctx, request, &store, &target);
        store.release().await?;
        return result;
    }
    let dry_run = request
        .query
        .get("dryRun")
        .is_some_and(|value| !value.is_empty());
    let result = write(ctx, request, &mut store, &target).await;
    match result {
        Ok(reply) => {
            if dry_run {
                store.release().await?;
            } else {
                // what the controllers left undone waits for the next pass
                let _problems = control::reconcile(&mut store, ctx).await;
                store.commit().await?;
            }
            Ok(reply)
        }
        Err(error) => {
            store.release().await?;
            Err(error)
        }
    }
}

/// The object as the requested version presents it.
pub fn present(resource: &Resource, object: &Value) -> Value {
    let mut object = object.clone();
    if let Value::Object(map) = &mut object {
        map.insert("apiVersion".to_string(), json!(resource.api_version()));
        map.insert("kind".to_string(), json!(resource.kind));
    }
    object
}

fn formed(
    resource: &Resource,
    request: &Request,
    object: &Value,
    now: Instant,
    version: &str,
) -> Value {
    match Form::of(&request.accept) {
        Form::Table => table::table(
            resource,
            core::slice::from_ref(object),
            now,
            Include::of(request.query.get("includeObject")),
            version,
            None,
            true,
        ),
        Form::Metadata => table::partial(object),
        Form::Object => present(resource, object),
    }
}

fn not_found(target: &Target) -> ApiError {
    ApiError::not_found(
        &target.resource.group,
        &target.resource.plural,
        target.name.as_deref().unwrap_or_default(),
    )
}

fn read(
    ctx: Ctx<'_>,
    request: &Request,
    store: &Store,
    target: &Target,
) -> ApiResult<Reply> {
    let resource = &target.resource;
    let storage = resource.storage();
    let namespace = if resource.namespaced {
        target.namespace.as_deref()
    } else {
        None
    };
    match (&target.name, target.sub.as_deref()) {
        (None, _) => {
            let labels = Selector::labels(
                request.query.get("labelSelector").unwrap_or_default(),
            )
            .ok_or_else(|| {
                ApiError::bad_request("the label selector is malformed")
            })?;
            let fields = Selector::fields(
                request.query.get("fieldSelector").unwrap_or_default(),
            )
            .ok_or_else(|| {
                ApiError::bad_request("the field selector is malformed")
            })?;
            if request.query.flag("watch") {
                return watch(ctx, request, store, target, labels, fields);
            }
            list(ctx, request, store, resource, namespace, &labels, &fields)
        }
        (Some(name), None | Some("status")) => {
            let object = store
                .find(&storage, namespace.unwrap_or_default(), name)
                .ok_or_else(|| not_found(target))?;
            let version =
                json::text(object, &["metadata", "resourceVersion"]).to_owned();
            Ok(Reply::json(
                200,
                &formed(resource, request, object, ctx.now, &version),
            ))
        }
        (Some(name), Some("scale")) => {
            let object = store
                .find(&storage, namespace.unwrap_or_default(), name)
                .ok_or_else(|| not_found(target))?;
            Ok(Reply::json(200, &scale_of(object)))
        }
        (Some(name), Some("log")) => {
            let object = store
                .find(&storage, namespace.unwrap_or_default(), name)
                .ok_or_else(|| not_found(target))?;
            log(ctx, request, store, object)
        }
        (Some(_), Some(sub)) => Err(ApiError::method(format!(
            "{}/{sub} streams through the node agent of the pod",
            resource.plural
        ))),
    }
}

fn list(
    ctx: Ctx<'_>,
    request: &Request,
    store: &Store,
    resource: &Resource,
    namespace: Option<&str>,
    labels: &Selector,
    fields: &Selector,
) -> ApiResult<Reply> {
    let start = request
        .query
        .get("continue")
        .filter(|token| !token.is_empty())
        .map(|token| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .ok_or_else(|| {
                    ApiError::bad_request("the continue token is malformed")
                })
        })
        .transpose()?;
    let limit = request
        .query
        .int("limit")
        .and_then(|limit| usize::try_from(limit).ok())
        .filter(|limit| *limit > 0);
    let mut items = Vec::new();
    let mut next = None;
    let mut remaining = 0usize;
    for (key, object) in store.range(&resource.storage(), namespace) {
        if start.as_deref().is_some_and(|start| key.as_str() < start) {
            continue;
        }
        if !labels.matches_labels(object) || !fields.matches_fields(object) {
            continue;
        }
        if limit.is_some_and(|limit| items.len() >= limit) {
            if next.is_none() {
                next = Some(
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(key.as_bytes()),
                );
            }
            remaining += 1;
            continue;
        }
        items.push(present(resource, object));
    }
    let version = store.seq.to_string();
    match Form::of(&request.accept) {
        Form::Table => Ok(Reply::json(
            200,
            &table::table(
                resource,
                &items,
                ctx.now,
                Include::of(request.query.get("includeObject")),
                &version,
                next.as_deref(),
                true,
            ),
        )),
        form => {
            let mut meta = Map::new();
            meta.insert("resourceVersion".to_string(), json!(version));
            if let Some(next) = &next {
                meta.insert("continue".to_string(), json!(next));
                meta.insert("remainingItemCount".to_string(), json!(remaining));
            }
            let (kind, api_version, items) = if form == Form::Metadata {
                (
                    String::from("PartialObjectMetadataList"),
                    String::from("meta.k8s.io/v1"),
                    items.iter().map(table::partial).collect(),
                )
            } else {
                (resource.list_kind(), resource.api_version(), items)
            };
            Ok(Reply::json(
                200,
                &json!({ "kind": kind, "apiVersion": api_version, "metadata": meta, "items": items }),
            ))
        }
    }
}

fn watch(
    ctx: Ctx<'_>,
    request: &Request,
    store: &Store,
    target: &Target,
    labels: Selector,
    fields: Selector,
) -> ApiResult<Reply> {
    let resource = &target.resource;
    let namespace = if resource.namespaced {
        target.namespace.clone()
    } else {
        None
    };
    let requested = request.query.get("resourceVersion").unwrap_or_default();
    let initial_end = request.query.flag("sendInitialEvents");
    let (since, initial) = match requested {
        _ if initial_end => {
            let initial = store
                .range(&resource.storage(), namespace.as_deref())
                .filter(|(_, object)| {
                    labels.matches_labels(object)
                        && fields.matches_fields(object)
                })
                .map(|(_, object)| object.clone())
                .collect();
            (store.seq, initial)
        }
        "" | "0" => {
            let initial = store
                .range(&resource.storage(), namespace.as_deref())
                .filter(|(_, object)| {
                    labels.matches_labels(object)
                        && fields.matches_fields(object)
                })
                .map(|(_, object)| object.clone())
                .collect();
            (store.seq, initial)
        }
        text => (
            text.parse::<u64>().map_err(|_| {
                ApiError::bad_request(format!(
                    "the resource version {text:?} is no number"
                ))
            })?,
            Vec::new(),
        ),
    };
    let timeout = request
        .query
        .int("timeoutSeconds")
        .filter(|secs| *secs > 0)
        .unwrap_or(ctx.settings.kube.watch_secs);
    Ok(Reply::Watch(Box::new(Watch {
        store_dir: store.dir().to_owned(),
        prefix: store::prefix(&resource.storage(), namespace.as_deref()),
        resource: resource.clone(),
        labels,
        fields,
        since,
        initial,
        initial_end,
        form: Form::of(&request.accept),
        include: Include::of(request.query.get("includeObject")),
        deadline: ctx.now.plus_secs(timeout),
        poll_ms: ctx.settings.kube.watch_poll_ms.max(10),
        heartbeat_secs: ctx.settings.kube.heartbeat_secs.max(1),
        bookmarks: request.query.flag("allowWatchBookmarks"),
    })))
}

fn log(
    ctx: Ctx<'_>,
    request: &Request,
    store: &Store,
    pod: &Value,
) -> ApiResult<Reply> {
    let name = json::name(pod);
    let containers = json::list(pod, &["spec", "containers"]);
    let wanted = match request.query.get("container") {
        Some(container) if !container.is_empty() => container.to_owned(),
        _ if containers.len() == 1 => {
            json::text(&containers[0], &["name"]).to_owned()
        }
        _ => {
            let names: Vec<&str> = containers
                .iter()
                .map(|c| json::text(c, &["name"]))
                .collect();
            return Err(ApiError::bad_request(format!(
                "a container name must be specified for pod {name}, choose one of: [{}]",
                names.join(" ")
            )));
        }
    };
    let statuses = json::list(pod, &["status", "containerStatuses"])
        .iter()
        .chain(json::list(pod, &["status", "initContainerStatuses"]));
    let mut found = None;
    for status in statuses {
        if json::text(status, &["name"]) == wanted {
            found = Some(status);
        }
    }
    let id = found
        .and_then(|status| json::str_at(status, &["containerID"]))
        .and_then(|id| id.split_once("://").map(|(_, id)| id))
        .filter(|id| !id.is_empty());
    let Some(id) = id else {
        return Err(ApiError::bad_request(format!(
            "container \"{wanted}\" in pod \"{name}\" is waiting to start: ContainerCreating"
        )));
    };
    let proc = ctx.settings.state_path("proc");
    Ok(Reply::Log(Log {
        files: vec![format!("{proc}/{id}.out"), format!("{proc}/{id}.err")],
        follow: request.query.flag("follow"),
        tail_lines: request
            .query
            .int("tailLines")
            .and_then(|lines| usize::try_from(lines).ok()),
        limit_bytes: request
            .query
            .int("limitBytes")
            .and_then(|bytes| usize::try_from(bytes).ok()),
        poll_ms: ctx.settings.kube.watch_poll_ms.max(10),
        store_dir: store.dir().to_owned(),
        pod_key: store::key("pods", json::namespace(pod), name),
    }))
}

/// The `autoscaling/v1` Scale of a workload.
fn scale_of(object: &Value) -> Value {
    let selector =
        Selector::from_object(json::at(object, &["spec", "selector"])).text();
    json!({
        "kind": "Scale",
        "apiVersion": "autoscaling/v1",
        "metadata": {
            "name": json::name(object),
            "namespace": json::namespace(object),
            "uid": json::uid(object),
            "resourceVersion": json::text(object, &["metadata", "resourceVersion"]),
            "creationTimestamp": json::text(object, &["metadata", "creationTimestamp"]),
        },
        "spec": { "replicas": json::int_at(object, &["spec", "replicas"]).unwrap_or(1) },
        "status": {
            "replicas": json::int_at(object, &["status", "replicas"]).unwrap_or(0),
            "selector": selector,
        },
    })
}

fn body(request: &Request) -> ApiResult<Value> {
    if request.body.is_empty() {
        return Ok(Value::Null);
    }
    let media = request
        .content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim();
    if media.contains("protobuf") && proto::is_envelope(&request.body) {
        return proto::decode(&request.body).map_err(ApiError::media);
    }
    if media.contains("protobuf") || media.contains("cbor") {
        return Err(ApiError::media(format!(
            "the server takes JSON request bodies; {media} names another encoding"
        )));
    }
    Ok(serde_json::from_slice(&request.body)?)
}

async fn write(
    ctx: Ctx<'_>,
    request: &Request,
    store: &mut Store,
    target: &Target,
) -> ApiResult<Reply> {
    let resource = &target.resource;
    match (request.method, &target.name, target.sub.as_deref()) {
        (Method::Post, None, None) if resource.plural == "bindings" => {
            let binding = body(request)?;
            let pod = json::name(&binding).to_owned();
            let node = json::text(&binding, &["target", "name"]).to_owned();
            bind(
                ctx,
                store,
                target.namespace.as_deref().unwrap_or("default"),
                &pod,
                &node,
            )?;
            Ok(Reply::json(201, &status::success("", "bindings", &pod, "")))
        }
        (Method::Post, None, None)
            if resource.group == "authorization.k8s.io" =>
        {
            // the API serves every caller: a review answers allowed, with
            // every verb on every resource for a rules review
            let mut review = json!({ "metadata": {}, "spec": {} });
            let status = if resource.kind == "SelfSubjectRulesReview" {
                json!({
                    "resourceRules": [{ "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"] }],
                    "nonResourceRules": [{ "verbs": ["*"], "nonResourceURLs": ["*"] }],
                    "incomplete": false,
                })
            } else {
                json!({ "allowed": true, "reason": "polylogy-kube serves every caller" })
            };
            json::set(&mut review, &["status"], status);
            Ok(Reply::json(201, &present(resource, &review)))
        }
        (Method::Post, None, None) => {
            let object = body(request)?;
            let created = create(
                ctx,
                store,
                resource,
                target.namespace.as_deref(),
                object,
            )
            .await?;
            Ok(Reply::json(201, &present(resource, &created)))
        }
        (Method::Post, Some(name), Some("binding")) => {
            let binding = body(request)?;
            let node = json::text(&binding, &["target", "name"]).to_owned();
            bind(
                ctx,
                store,
                target.namespace.as_deref().unwrap_or("default"),
                name,
                &node,
            )?;
            Ok(Reply::json(201, &status::success("", "pods", name, "")))
        }
        (Method::Post, Some(name), Some("eviction")) => {
            let key = store::key(
                "pods",
                target.namespace.as_deref().unwrap_or_default(),
                name,
            );
            if store.get(&key).is_none() {
                return Err(not_found(target));
            }
            delete(ctx, store, resource, &key, &Value::Null, &request.query)?;
            Ok(Reply::json(
                201,
                &status::success("policy", "evictions", name, ""),
            ))
        }
        (Method::Put, Some(name), None) => {
            let object = body(request)?;
            let updated = update(
                ctx,
                store,
                resource,
                target.namespace.as_deref(),
                name,
                object,
                false,
            )?;
            Ok(Reply::json(200, &present(resource, &updated)))
        }
        (Method::Put, Some(name), Some("status")) => {
            let object = body(request)?;
            let updated = update(
                ctx,
                store,
                resource,
                target.namespace.as_deref(),
                name,
                object,
                true,
            )?;
            Ok(Reply::json(200, &present(resource, &updated)))
        }
        (Method::Put, Some(name), Some("finalize")) => {
            let object = body(request)?;
            let key = store::key(&resource.storage(), "", name);
            let mut current =
                store.get(&key).cloned().ok_or_else(|| not_found(target))?;
            json::set(
                &mut current,
                &["spec", "finalizers"],
                json::at(&object, &["spec", "finalizers"])
                    .cloned()
                    .unwrap_or(json!([])),
            );
            let stored = store.put(&key, current);
            Ok(Reply::json(200, &present(resource, &stored)))
        }
        (Method::Put | Method::Patch, Some(name), Some("scale")) => {
            let key = store::key(
                &resource.storage(),
                target.namespace.as_deref().unwrap_or_default(),
                name,
            );
            let current =
                store.get(&key).cloned().ok_or_else(|| not_found(target))?;
            let mut scale = scale_of(&current);
            let input = body(request)?;
            if request.method == Method::Put {
                scale = input;
            } else {
                let kind =
                    PatchType::of(&request.content_type).ok_or_else(|| {
                        ApiError::media(format!(
                            "the patch type {:?} is unknown",
                            request.content_type
                        ))
                    })?;
                patch::apply(kind, "autoscaling", "Scale", &mut scale, &input)
                    .map_err(|message| {
                        ApiError::invalid("autoscaling", "Scale", name, message)
                    })?;
            }
            let replicas = json::int_at(&scale, &["spec", "replicas"])
                .ok_or_else(|| {
                    ApiError::invalid(
                        "autoscaling",
                        "Scale",
                        name,
                        "spec.replicas is required",
                    )
                })?;
            let mut next = current.clone();
            json::set(&mut next, &["spec", "replicas"], json!(replicas));
            defaults::bump_generation(resource, &current, &mut next);
            let stored = store.put(&key, next);
            Ok(Reply::json(200, &scale_of(&stored)))
        }
        (Method::Patch, Some(name), sub @ (None | Some("status"))) => {
            let patched = patch_object(
                ctx,
                store,
                resource,
                target.namespace.as_deref(),
                name,
                request,
                sub.is_some(),
            )
            .await?;
            Ok(Reply::json(200, &present(resource, &patched)))
        }
        (Method::Delete, Some(name), None) => {
            let key = store::key(
                &resource.storage(),
                if resource.namespaced {
                    target.namespace.as_deref().unwrap_or_default()
                } else {
                    ""
                },
                name,
            );
            if store.get(&key).is_none() {
                return Err(not_found(target));
            }
            let options = body(request)?;
            let answer =
                delete(ctx, store, resource, &key, &options, &request.query)?;
            Ok(Reply::json(200, &present(resource, &answer)))
        }
        (Method::Delete, None, None) => {
            let labels = Selector::labels(
                request.query.get("labelSelector").unwrap_or_default(),
            )
            .ok_or_else(|| {
                ApiError::bad_request("the label selector is malformed")
            })?;
            let fields = Selector::fields(
                request.query.get("fieldSelector").unwrap_or_default(),
            )
            .ok_or_else(|| {
                ApiError::bad_request("the field selector is malformed")
            })?;
            let namespace = if resource.namespaced {
                target.namespace.as_deref()
            } else {
                None
            };
            let keys: Vec<String> = store
                .range(&resource.storage(), namespace)
                .filter(|(_, object)| {
                    labels.matches_labels(object)
                        && fields.matches_fields(object)
                })
                .map(|(key, _)| key.clone())
                .collect();
            let options = body(request)?;
            let mut items = Vec::new();
            for key in keys {
                items.push(present(
                    resource,
                    &delete(
                        ctx,
                        store,
                        resource,
                        &key,
                        &options,
                        &request.query,
                    )?,
                ));
            }
            Ok(Reply::json(
                200,
                &json!({
                    "kind": resource.list_kind(),
                    "apiVersion": resource.api_version(),
                    "metadata": { "resourceVersion": store.seq.to_string() },
                    "items": items,
                }),
            ))
        }
        _ => Err(ApiError::method(format!(
            "{:?} on {} names no verb",
            request.method, request.path
        ))),
    }
}

/// Whether a namespace takes new objects.
fn namespace_open(store: &Store, namespace: &str) -> ApiResult<()> {
    let Some(object) = store.find("namespaces", "", namespace) else {
        return Err(ApiError::not_found("", "namespaces", namespace));
    };
    if json::deleting(object) {
        return Err(ApiError::forbidden(format!(
            "unable to create new content in namespace {namespace} because it is being terminated"
        ))
        .about("", "namespaces", namespace));
    }
    Ok(())
}

/// Creates one object.
pub async fn create(
    ctx: Ctx<'_>,
    store: &mut Store,
    resource: &Resource,
    namespace: Option<&str>,
    mut object: Value,
) -> ApiResult<Value> {
    if !object.is_object() {
        return Err(ApiError::bad_request("the body is no JSON object"));
    }
    let kind = json::text(&object, &["kind"]);
    if !kind.is_empty() && kind != resource.kind {
        return Err(ApiError::bad_request(format!(
            "the kind {kind:?} of the body differs from the kind {:?} the path names",
            resource.kind
        )));
    }
    let body_namespace =
        json::text(&object, &["metadata", "namespace"]).to_owned();
    let namespace = if resource.namespaced {
        let path = namespace.unwrap_or_default();
        match (path.is_empty(), body_namespace.is_empty()) {
            (false, false) if path != body_namespace => {
                return Err(ApiError::bad_request(
                    "the namespace of the provided object differs from the namespace sent on the request",
                ));
            }
            (false, _) => Some(path.to_owned()),
            (true, false) => Some(body_namespace),
            (true, true) => Some(String::from("default")),
        }
    } else {
        None
    };
    let mut name = json::name(&object).to_owned();
    if name.is_empty() {
        let base =
            json::text(&object, &["metadata", "generateName"]).to_owned();
        if base.is_empty() {
            return Err(ApiError::invalid(
                &resource.group,
                &resource.kind,
                "",
                "metadata.name: Required value: name or generateName is required",
            ));
        }
        loop {
            let candidate = format!("{base}{}", clock::suffix(5).await?);
            if store
                .find(
                    &resource.storage(),
                    namespace.as_deref().unwrap_or_default(),
                    &candidate,
                )
                .is_none()
            {
                name = candidate;
                break;
            }
        }
        json::object_mut(&mut object, &["metadata"])
            .insert("name".to_string(), json!(name));
    }
    if !valid_name(&name) {
        return Err(ApiError::invalid(
            &resource.group,
            &resource.kind,
            &name,
            "metadata.name: Invalid value: a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.'",
        ));
    }
    if let Some(namespace) = &namespace {
        namespace_open(store, namespace)?;
    }
    let key = store::key(
        &resource.storage(),
        namespace.as_deref().unwrap_or_default(),
        &name,
    );
    if store.get(&key).is_some() {
        return Err(ApiError::already_exists(
            &resource.group,
            &resource.plural,
            &name,
        ));
    }
    defaults::metadata(resource, &mut object, namespace.as_deref(), ctx.now)
        .await?;
    defaults::on_create(
        resource,
        &mut object,
        store,
        &ctx.settings.kube,
        ctx.now,
    );
    Ok(store.put(&key, object))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'.' | b':')
        })
}

/// Whether a resource keeps `status` away from its main endpoint.
fn guards_status(resource: &Resource) -> bool {
    resource.has("status")
}

/// The finishing steps of every update: server fields, status
/// guarding, generation, optimistic concurrency and finalization.
fn finish_update(
    store: &mut Store,
    resource: &Resource,
    key: &str,
    current: &Value,
    mut next: Value,
    status_only: bool,
    requested_version: &str,
) -> ApiResult<Value> {
    let name = json::name(current).to_owned();
    let current_version = json::text(current, &["metadata", "resourceVersion"]);
    if !requested_version.is_empty() && requested_version != current_version {
        return Err(ApiError::conflict(
            &resource.group,
            &resource.plural,
            &name,
        ));
    }
    if status_only {
        let mut merged = current.clone();
        json::set(
            &mut merged,
            &["status"],
            next.get("status").cloned().unwrap_or_else(|| json!({})),
        );
        next = merged;
    } else {
        if guards_status(resource) {
            match current.get("status") {
                Some(status) => {
                    json::set(&mut next, &["status"], status.clone())
                }
                None => {
                    json::remove(&mut next, &["status"]);
                }
            }
        }
        patch::keep_server_fields(current, &mut next);
        if let Value::Object(map) = &mut next {
            map.insert("apiVersion".to_string(), json!(resource.api_version()));
            map.insert("kind".to_string(), json!(resource.kind));
        }
        let meta = json::object_mut(&mut next, &["metadata"]);
        meta.insert("name".to_string(), json!(name));
        if resource.namespaced {
            meta.insert(
                "namespace".to_string(),
                json!(json::namespace(current)),
            );
        }
        if resource.kind == "Secret" && resource.group.is_empty() {
            defaults::string_data(&mut next);
        }
        defaults::bump_generation(resource, current, &mut next);
    }
    if json::deleting(&next)
        && json::finalizers(&next).is_empty()
        && finalizable(resource, &next)
    {
        store.delete(key);
        return Ok(next);
    }
    Ok(store.put(key, next))
}

/// Whether an object leaves the store once its finalizers are gone (a pod
/// on a node waits for its node agent as well).
fn finalizable(resource: &Resource, object: &Value) -> bool {
    !(resource.group.is_empty()
        && resource.kind == json::Kind::Pod.name()
        && !json::text(object, &["spec", "nodeName"]).is_empty()
        && json::int_at(object, &["metadata", "deletionGracePeriodSeconds"])
            .unwrap_or(0)
            > 0)
}

fn update(
    _ctx: Ctx<'_>,
    store: &mut Store,
    resource: &Resource,
    namespace: Option<&str>,
    name: &str,
    object: Value,
    status_only: bool,
) -> ApiResult<Value> {
    if !object.is_object() {
        return Err(ApiError::bad_request("the body is no JSON object"));
    }
    let body_name = json::name(&object);
    if !body_name.is_empty() && body_name != name {
        return Err(ApiError::bad_request(format!(
            "the name of the object ({body_name}) differs from the name on the URL ({name})"
        )));
    }
    let namespace = if resource.namespaced {
        namespace.unwrap_or_default()
    } else {
        ""
    };
    let key = store::key(&resource.storage(), namespace, name);
    let current = store.get(&key).cloned().ok_or_else(|| {
        ApiError::not_found(&resource.group, &resource.plural, name)
    })?;
    let requested =
        json::text(&object, &["metadata", "resourceVersion"]).to_owned();
    finish_update(
        store,
        resource,
        &key,
        &current,
        object,
        status_only,
        &requested,
    )
}

async fn patch_object(
    ctx: Ctx<'_>,
    store: &mut Store,
    resource: &Resource,
    namespace: Option<&str>,
    name: &str,
    request: &Request,
    status_only: bool,
) -> ApiResult<Value> {
    let kind = PatchType::of(&request.content_type).ok_or_else(|| {
        ApiError::media(format!(
            "the patch type {:?} is unknown",
            request.content_type
        ))
    })?;
    let input = body(request)?;
    let namespace = if resource.namespaced {
        namespace.unwrap_or_default()
    } else {
        ""
    };
    let key = store::key(&resource.storage(), namespace, name);
    let Some(current) = store.get(&key).cloned() else {
        if kind == PatchType::Apply && !status_only {
            let mut object = input;
            json::object_mut(&mut object, &["metadata"])
                .insert("name".to_string(), json!(name));
            let created = create(
                ctx,
                store,
                resource,
                Some(namespace).filter(|ns| !ns.is_empty()),
                object,
            )
            .await?;
            return Ok(created);
        }
        return Err(ApiError::not_found(
            &resource.group,
            &resource.plural,
            name,
        ));
    };
    let mut next = current.clone();
    patch::apply(kind, &resource.group, &resource.kind, &mut next, &input)
        .map_err(|message| {
            ApiError::invalid(&resource.group, &resource.kind, name, message)
        })?;
    let requested = match kind {
        PatchType::Json => String::new(),
        _ => json::text(&input, &["metadata", "resourceVersion"]).to_owned(),
    };
    if !requested.is_empty() {
        json::object_mut(&mut next, &["metadata"]).insert(
            "resourceVersion".to_string(),
            json!(json::text(&current, &["metadata", "resourceVersion"])),
        );
    }
    finish_update(
        store,
        resource,
        &key,
        &current,
        next,
        status_only,
        &requested,
    )
}

/// The grace period and propagation of a delete.
struct DeleteOptions {
    grace: Option<i64>,
    propagation: String,
    uid: String,
    version: String,
}

fn delete_options(options: &Value, query: &Query) -> DeleteOptions {
    let grace = json::int_at(options, &["gracePeriodSeconds"])
        .or_else(|| query.int("gracePeriodSeconds"));
    let propagation = json::str_at(options, &["propagationPolicy"])
        .or_else(|| query.get("propagationPolicy"))
        .map(ToOwned::to_owned)
        .or_else(|| match json::bool_at(options, &["orphanDependents"]) {
            Some(true) => Some(String::from("Orphan")),
            _ => None,
        })
        .unwrap_or_else(|| String::from("Background"));
    DeleteOptions {
        grace,
        propagation,
        uid: json::text(options, &["preconditions", "uid"]).to_owned(),
        version: json::text(options, &["preconditions", "resourceVersion"])
            .to_owned(),
    }
}

/// Deletes one object by the Kubernetes rules: finalizers hold it with a
/// deletion stamp, a pod on a node waits for its agent for the grace period,
/// and everything else leaves at once. Answers the last state.
pub fn delete(
    ctx: Ctx<'_>,
    store: &mut Store,
    resource: &Resource,
    key: &str,
    options: &Value,
    query: &Query,
) -> ApiResult<Value> {
    let current = store.get(key).cloned().ok_or_else(|| {
        ApiError::internal("the object left during the delete")
    })?;
    let name = json::name(&current).to_owned();
    let options = delete_options(options, query);
    if !options.uid.is_empty() && options.uid != json::uid(&current) {
        return Err(ApiError::conflict(
            &resource.group,
            &resource.plural,
            &name,
        ));
    }
    if !options.version.is_empty()
        && options.version
            != json::text(&current, &["metadata", "resourceVersion"])
    {
        return Err(ApiError::conflict(
            &resource.group,
            &resource.plural,
            &name,
        ));
    }
    let is_pod =
        resource.group.is_empty() && resource.kind == json::Kind::Pod.name();
    let mut finalizers = json::finalizers(&current);
    if resource.group.is_empty()
        && resource.kind == json::Kind::Namespace.name()
    {
        let mut next = current;
        if !json::deleting(&next) {
            json::object_mut(&mut next, &["metadata"])
                .insert("deletionTimestamp".to_string(), json!(ctx.now.time()));
            json::object_mut(&mut next, &["metadata"])
                .insert("deletionGracePeriodSeconds".to_string(), json!(0));
        }
        json::set(&mut next, &["status", "phase"], json!("Terminating"));
        return Ok(store.put(key, next));
    }
    let propagation = match options.propagation.as_str() {
        "Foreground" => Some(json::Finalizer::ForegroundDeletion),
        "Orphan" => Some(json::Finalizer::Orphan),
        _ => None,
    };
    if let Some(finalizer) = propagation
        && !finalizers.iter().any(|f| f == finalizer.name())
    {
        finalizers.push(String::from(finalizer.name()));
    }
    let node = json::text(&current, &["spec", "nodeName"]).to_owned();
    let terminal = matches!(
        json::text(&current, &["status", "phase"]),
        "Succeeded" | "Failed"
    );
    let grace = if is_pod {
        options
            .grace
            .unwrap_or_else(|| {
                json::int_at(
                    &current,
                    &["spec", "terminationGracePeriodSeconds"],
                )
                .unwrap_or(30)
            })
            .max(0)
    } else {
        0
    };
    let waits_for_agent = is_pod
        && grace > 0
        && !node.is_empty()
        && !terminal
        && control::node_ready_at(
            store,
            &node,
            ctx.now,
            ctx.settings.kube.node_grace_secs,
        );
    if json::deleting(&current) {
        // a second delete shortens a pod's grace period down to a force
        // delete
        if is_pod && options.grace == Some(0) && finalizers.is_empty() {
            return Ok(store.delete(key).unwrap_or(current));
        }
        let mut next = current;
        json::set_finalizers(&mut next, &finalizers);
        return Ok(store.put(key, next));
    }
    if waits_for_agent || !finalizers.is_empty() {
        let mut next = current;
        let meta = json::object_mut(&mut next, &["metadata"]);
        let stamp = if waits_for_agent {
            ctx.now.plus_secs(grace)
        } else {
            ctx.now
        };
        meta.insert("deletionTimestamp".to_string(), json!(stamp.time()));
        meta.insert(
            "deletionGracePeriodSeconds".to_string(),
            json!(if waits_for_agent { grace } else { 0 }),
        );
        json::set_finalizers(&mut next, &finalizers);
        return Ok(store.put(key, next));
    }
    Ok(store.delete(key).unwrap_or(current))
}

/// Binds a pod to a node.
pub fn bind(
    ctx: Ctx<'_>,
    store: &mut Store,
    namespace: &str,
    pod: &str,
    node: &str,
) -> ApiResult<()> {
    let key = store::key("pods", namespace, pod);
    let mut object = store
        .get(&key)
        .cloned()
        .ok_or_else(|| ApiError::not_found("", "pods", pod))?;
    let bound = json::text(&object, &["spec", "nodeName"]);
    if !bound.is_empty() {
        return Err(ApiError::conflict("", "pods", pod));
    }
    if node.is_empty() {
        return Err(ApiError::invalid(
            "",
            "Binding",
            pod,
            "target.name: Required value",
        ));
    }
    json::set(&mut object, &["spec", "nodeName"], json!(node));
    json::set_condition(
        &mut object,
        "PodScheduled",
        "True",
        "",
        "",
        &ctx.now.time(),
    );
    store.put(&key, object);
    Ok(())
}
