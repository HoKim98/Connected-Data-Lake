//! The `CopyObject` and `PutObject` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

use cdl::prelude::{models::api::copy_object::CopyObjectResult, *};
use wasm_direct_service_s3_object_post::put_object;

/// Serves `CopyObject` when `X-Amz-Copy-Source` names a source, and
/// `PutObject` otherwise.
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
        method = "PUT",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    match handle.get_header_first("X-Amz-Copy-Source") {
        // CopyObject
        Some(path) => {
            // Sign in
            let cdl = ConnectedDataLake::login(&handle).await?;
            let bucket = cdl.target_bucket().await?;
            let object = bucket.target_object()?;

            // Find
            let create = false;
            let bucket = cdl.bucket(path, create).await?;
            let key = bucket.target_object()?;

            // Call
            let src = key.open().await?;
            let dst = &object;
            let result = src.copy_to(dst).await;

            // Close
            if let Err(error) = src.close().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close the source object: {error}"
                );
            }
            result?;

            // Return
            let body = CopyObjectResult {
                etag: None,
                last_modified: None,
            };
            handle.ok().await?.xml(&body).await
        }
        // PutObject
        None => {
            let api = put_object::Api { handle };
            api.handle().await
        }
    }
}
