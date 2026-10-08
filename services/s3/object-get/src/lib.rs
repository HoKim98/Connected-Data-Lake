//! The `GetObject` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

use cdl::prelude::*;

/// Streams the target object into the response (`GetObject`).
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Sign in
    let cdl = ConnectedDataLake::login(&handle).await?;
    let bucket = cdl.target_bucket().await?;
    let object = bucket.target_object()?;

    // Query
    let object = object.open().await?;

    // Call
    let response = handle.ok().await?;
    object.append_to(response).await
}
