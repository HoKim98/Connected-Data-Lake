//! The `HeadBucket` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

use cdl::prelude::*;

/// Answers whether the target bucket exists (`HeadBucket`).
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}/?$",
        method = "HEAD",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Sign in
    let cdl = ConnectedDataLake::login(&handle).await?;

    // Call
    let _ = cdl.target_bucket().await?;

    // Return
    handle.ok().await?.send().await
}
