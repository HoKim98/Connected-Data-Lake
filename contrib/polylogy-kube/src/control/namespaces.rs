//! Namespace termination: a deleting namespace deletes its content, and
//! once nothing is left its `kubernetes` finalizer goes and the namespace
//! leaves the store.

use alloc::{string::String, vec::Vec};

use serde_json::json;

use crate::{
    api::Ctx, defaults::NAMESPACE_FINALIZER, json, registry::Registry,
    status::ApiResult, store::Store,
};

pub fn run(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let terminating: Vec<(String, String)> = store
        .range("namespaces", None)
        .filter(|(_, namespace)| json::deleting(namespace))
        .map(|(key, namespace)| (key.clone(), json::name(namespace).into()))
        .collect();
    for (key, namespace) in terminating {
        let content: Vec<String> = store
            .keys()
            .filter(|key| key.split('/').nth(1) == Some(namespace.as_str()))
            .cloned()
            .collect();
        for item in &content {
            let Some(object) = store.get(item) else {
                continue;
            };
            if json::deleting(object) {
                continue;
            }
            let storage = item.split('/').next().unwrap_or_default();
            let Some(resource) = registry
                .resources
                .iter()
                .find(|resource| resource.storage() == storage)
                .cloned()
            else {
                store.delete(item);
                continue;
            };
            super::remove(store, ctx, &resource, item)?;
        }
        let left = store
            .keys()
            .any(|key| key.split('/').nth(1) == Some(namespace.as_str()));
        if left {
            continue;
        }
        let Some(mut object) = store.get(&key).cloned() else {
            continue;
        };
        let finalizers: Vec<serde_json::Value> =
            json::list(&object, &["spec", "finalizers"])
                .iter()
                .filter(|finalizer| {
                    finalizer.as_str() != Some(NAMESPACE_FINALIZER)
                })
                .cloned()
                .collect();
        json::set(&mut object, &["spec", "finalizers"], json!(finalizers));
        if finalizers.is_empty() && json::finalizers(&object).is_empty() {
            store.delete(&key);
        } else {
            store.put(&key, object);
        }
    }
    Ok(())
}
