//! The `ListBuckets` guest of the S3 service.
#![cfg_attr(feature = "export", feature(type_alias_impl_trait))]
#![no_std]

use cdl::prelude::{
    models::{api::list_buckets::ListAllMyBucketsResult, user::BucketOwner},
    *,
};

/// Lists the buckets of the signed-in user (`ListBuckets`).
#[cfg_attr(
    feature = "export",
    offload(
        route = r"^/?$",
        method = "GET",
        arch = "CPU",
        protocol = "L7/http"
    )
)]
pub async fn handle(handle: HttpHandle) -> Result<HttpResponse> {
    // Sign in
    let cdl = ConnectedDataLake::login(&handle).await?;
    let buckets = cdl.list_buckets().await?;

    // Call
    let body = ListAllMyBucketsResult {
        owner: BucketOwner {
            id: cdl.access_key().into(),
            display_name: None,
        },
        buckets,
    };

    // Return
    handle.ok().await?.xml(&body).await
}
