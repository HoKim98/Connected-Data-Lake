#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

mod delete_object;

use cdl::prelude::*;
use serde::Deserialize;

#[derive(Default, Deserialize)]
enum Delete {
    #[default]
    #[serde(rename = "")]
    Request,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    #[serde(default)]
    delete: Option<Delete>,
}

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
        // DeleteObject
        let api = self::delete_object::Api { handle };
        api.handle().await
    } else {
        bail!(InvalidInput)
    }
}
