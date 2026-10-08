//! The bucket-level `GET` guest of the S3 service.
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

/// The `list-type` query parameter.
#[derive(Default, Deserialize)]
enum ListType {
    /// `list-type=2`: `ListObjectsV2`.
    #[default]
    #[serde(rename = "2")]
    V2,
}

/// The `location` query parameter.
#[derive(Default, Deserialize)]
enum Location {
    /// `?location`: a `GetBucketLocation` request.
    #[default]
    #[serde(rename = "")]
    Request,
}

/// The `object-lock` query parameter.
#[derive(Default, Deserialize)]
enum ObjectLock {
    /// `?object-lock`: a `GetObjectLockConfiguration` request.
    #[default]
    #[serde(rename = "")]
    Request,
}

/// The `versioning` query parameter.
#[derive(Default, Deserialize)]
enum Versioning {
    /// `?versioning`: a `GetBucketVersioning` request.
    #[default]
    #[serde(rename = "")]
    Request,
}

/// The query of a bucket-level `GET`.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    /// The character that groups keys into common prefixes.
    #[serde(default)]
    delimiter: Delimiter,
    /// The listing version.
    #[serde(default)]
    list_type: ListType,
    /// The `GetBucketLocation` switch.
    #[serde(default)]
    location: Option<Location>,
    /// The `GetObjectLockConfiguration` switch.
    #[serde(default)]
    object_lock: Option<ObjectLock>,
    /// The prefix the listed keys start with.
    #[serde(default)]
    prefix: Option<String>,
    /// The `GetBucketVersioning` switch.
    #[serde(default)]
    versioning: Option<Versioning>,
    /// The object versions the listing covers.
    #[serde(default)]
    versions: self::list_objects_v2::Versions,
}

/// Serves the bucket-level `GET` family: `GetBucketLocation`,
/// `GetObjectLockConfiguration`, `GetBucketVersioning` and `ListObjectsV2`.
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
        list_type,
        location,
        object_lock,
        prefix,
        versioning,
        versions,
    } = handle.query()?;

    // Call API
    if let Some(Location::Request) = location {
        // GetBucketLocation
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
                    handle,
                    prefix: prefix.unwrap_or_default(),
                    versions,
                };
                api.handle().await
            }
        }
    }
}
