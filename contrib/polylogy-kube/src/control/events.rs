//! `v1` Events the controllers write, folded by object, reason and message,
//! and kept for one hour after their last occurrence.

use alloc::{format, string::ToString, vec::Vec};

use serde_json::{Value, json};

use crate::{
    api::Ctx,
    clock::{self, Instant},
    json,
    status::ApiResult,
    store::{self, Store},
};

/// Seconds an event stays after its last occurrence.
const EVENT_SECS: i64 = 3600;

/// Records one event about `object`.
pub async fn record(
    store: &mut Store,
    ctx: Ctx<'_>,
    object: &Value,
    kind: &str,
    reason: &str,
    message: &str,
) -> ApiResult<()> {
    let namespace = match json::namespace(object) {
        "" => "default",
        namespace => namespace,
    };
    let uid = json::uid(object);
    let found = store
        .range("events", Some(namespace))
        .find(|(_, event)| {
            json::text(event, &["involvedObject", "uid"]) == uid
                && json::text(event, &["reason"]) == reason
                && json::text(event, &["message"]) == message
        })
        .map(|(key, event)| (key.clone(), event.clone()));
    let stamp = ctx.now.time();
    if let Some((key, mut event)) = found {
        let count = json::int_at(&event, &["count"]).unwrap_or(1) + 1;
        json::set(&mut event, &["count"], json!(count));
        json::set(&mut event, &["lastTimestamp"], json!(stamp));
        store.put(&key, event);
        return Ok(());
    }
    let suffix = clock::suffix(10).await?;
    let name = format!("{}.{suffix}", json::name(object));
    let event = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "uid": clock::uid().await?,
            "creationTimestamp": stamp,
        },
        "involvedObject": {
            "apiVersion": json::text(object, &["apiVersion"]),
            "kind": json::text(object, &["kind"]),
            "name": json::name(object),
            "namespace": json::namespace(object),
            "uid": uid,
            "resourceVersion": json::text(object, &["metadata", "resourceVersion"]),
        },
        "reason": reason,
        "message": message,
        "type": kind,
        "source": { "component": "polylogy-kube" },
        "reportingComponent": "polylogy-kube",
        "reportingInstance": "polylogy-kube",
        "firstTimestamp": stamp,
        "lastTimestamp": stamp,
        "count": 1,
    });
    store.put(&store::key("events", namespace, &name.to_string()), event);
    Ok(())
}

/// Drops the events older than [`EVENT_SECS`].
pub fn expire(store: &mut Store, ctx: Ctx<'_>) {
    let old: Vec<_> = store
        .range("events", None)
        .filter(|(_, event)| {
            let last = json::str_at(event, &["lastTimestamp"])
                .or_else(|| json::str_at(event, &["metadata", "creationTimestamp"]))
                .and_then(Instant::parse);
            last.is_some_and(|last| last.secs_until(ctx.now) > EVENT_SECS)
        })
        .map(|(key, _)| key.clone())
        .collect();
    for key in old {
        store.delete(&key);
    }
}
