//! The `HeadObject` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

use cdl::prelude::*;

/// Answers the metadata of the target object (`HeadObject`).
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
        method = "HEAD",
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
    let metadata = object.metadata().await?;

    // Filter a file
    if !metadata.is_file() {
        return handle.not_found().await?.send().await;
    }

    // Return
    let mut response = handle.ok().await?;
    metadata.append_to(&mut response)?;
    response.send().await
}
