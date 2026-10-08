//! The bucket-level `POST` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

extern crate alloc;

mod delete_object;

use cdl::prelude::*;
use serde::Deserialize;

/// The `delete` query parameter.
#[derive(Default, Deserialize)]
enum Delete {
    /// `?delete`: a `DeleteObjects` request.
    #[default]
    #[serde(rename = "")]
    Request,
}

/// The query of a bucket-level `POST`.
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    /// The `DeleteObjects` switch.
    #[serde(default)]
    delete: Option<Delete>,
}

/// Serves the bucket-level `POST` family: `?delete` takes a
/// `DeleteObjects` request.
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}/?$",
        method = "POST",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Parse the user query
    let Query { delete } = handle.query()?;

    // Call API
    if let Some(Delete::Request) = delete {
        // DeleteObjects
        let api = self::delete_object::Api { handle };
        api.handle().await
    } else {
        bail!(InvalidInput)
    }
}
