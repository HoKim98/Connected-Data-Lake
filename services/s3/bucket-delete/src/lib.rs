//! The `DeleteBucket` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

use cdl::prelude::*;

/// Deletes the empty target bucket (`DeleteBucket`).
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}/?$",
        method = "DELETE",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Sign in
    let cdl = ConnectedDataLake::login(&handle).await?;
    let bucket = cdl.target_bucket().await?;

    // Delete an empty bucket
    bucket.delete().await?;

    // Return
    handle.empty().await?.send().await
}
