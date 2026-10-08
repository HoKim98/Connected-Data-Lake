//! The object-level `POST` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

pub mod put_object;

use cdl::prelude::*;
use serde::Deserialize;

/// The `uploads` query parameter.
#[derive(Default, Deserialize)]
enum Uploads {
    /// `?uploads`: a `PutObject` upload.
    #[default]
    #[serde(rename = "")]
    Request,
}

/// The query of an object-level `POST`.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    /// The upload switch.
    #[serde(default)]
    uploads: Option<Uploads>,
}

/// Serves the object-level `POST` family: `?uploads` takes a
/// `PutObject` upload.
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
        method = "POST",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Parse the user query
    let Query { uploads } = handle.query()?;

    // Call API
    if let Some(Uploads::Request) = uploads {
        // PutObject
        let api = self::put_object::Api { handle };
        api.handle().await
    } else {
        bail!(InvalidInput)
    }
}
