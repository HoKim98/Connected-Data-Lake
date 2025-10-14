mod get_bucket_location;
mod get_bucket_versioning;
mod get_object_lock_configuration;
mod list_objects_v2;

use cdl_model_s3::api::list_objects_v2::Delimiter;
use serde::Deserialize;
use wasm_direct_sdk::{prelude::*, proto::http::*};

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

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}/?$",
    method = "GET",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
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
    } = request.query()?;

    // Call API
    if let Some(Location::Request) = location {
        // GetObjectLocation
        let api = self::get_bucket_location::Api { request, response };
        api.handle()
    } else if let Some(ObjectLock::Request) = object_lock {
        // GetObjectLockConfiguration
        let api = self::get_object_lock_configuration::Api { request, response };
        api.handle()
    } else if let Some(Versioning::Request) = versioning {
        // GetBucketVersioning
        let api = self::get_bucket_versioning::Api { request, response };
        api.handle()
    } else {
        match list_type {
            // ListObjectsV2
            ListType::V2 => {
                let api = self::list_objects_v2::Api {
                    delimiter,
                    encoding_type,
                    prefix: prefix.unwrap_or_default(),
                    request,
                    response,
                    versions,
                };
                api.handle()
            }
        }
    }
}
