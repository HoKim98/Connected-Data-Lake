#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;

mod get_bucket_location;
mod get_bucket_versioning;
mod get_object_lock_configuration;
mod list_objects_v2;

use alloc::string::String;

use cdl::prelude::{models::api::list_objects_v2::Delimiter, *};
use serde::Deserialize;

#[derive(Default, Deserialize)]
enum ListType {
    #[default]
    #[serde(rename = "2")]
    V2,
}

#[derive(Default, Deserialize)]
enum Location {
    #[default]
    #[serde(rename = "")]
    Request,
}

#[derive(Default, Deserialize)]
enum ObjectLock {
    #[default]
    #[serde(rename = "")]
    Request,
}

#[derive(Default, Deserialize)]
enum Versioning {
    #[default]
    #[serde(rename = "")]
    Request,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    #[serde(default)]
    delimiter: Delimiter,
    #[serde(default)]
    encoding_type: self::list_objects_v2::EncodingType,
    // #[serde(default = "Query::default_fetch_owner")]
    // fetch_owner: bool,
    #[serde(default)]
    list_type: ListType,
    #[serde(default)]
    location: Option<Location>,
    #[serde(default)]
    object_lock: Option<ObjectLock>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    versioning: Option<Versioning>,
    #[serde(default)]
    versions: self::list_objects_v2::Versions,
}

// impl Query {
//     const fn default_fetch_owner() -> bool {
//         true
//     }
// }

#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}/?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Parse the user query
    let Query {
        delimiter,
        encoding_type,
        // fetch_owner,
        list_type,
        location,
        object_lock,
        prefix,
        versioning,
        versions,
    } = handle.query()?;

    // Call API
    if let Some(Location::Request) = location {
        // GetObjectLocation
        let api = self::get_bucket_location::Api { handle };
        api.handle().await
    } else if let Some(ObjectLock::Request) = object_lock {
        // GetObjectLockConfiguration
        let api = self::get_object_lock_configuration::Api { handle };
        api.handle().await
    } else if let Some(Versioning::Request) = versioning {
        // GetBucketVersioning
        let api = self::get_bucket_versioning::Api { handle };
        api.handle().await
    } else {
        match list_type {
            // ListObjectsV2
            ListType::V2 => {
                let api = self::list_objects_v2::Api {
                    delimiter,
                    encoding_type,
                    handle,
                    prefix: prefix.unwrap_or_default(),
                    versions,
                };
                api.handle().await
            }
        }
    }
}
