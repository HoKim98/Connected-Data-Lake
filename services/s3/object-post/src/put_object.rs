//! `PutObject`.

use cdl::prelude::*;

/// `PutObject` from a `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` body.
pub struct Api {
    /// The request.
    pub handle: HttpHandle,
}

impl Api {
    /// Copies the decoded body into the target object.
    pub async fn handle(self) -> Result<HttpResponse> {
        let Self { mut handle } = self;

        // Sign in
        let cdl = ConnectedDataLake::login(&handle).await?;
        let bucket = cdl.target_bucket().await?;
        let object = bucket.target_object()?.to_owned();

        // Decode
        let src = match handle.get_header_first("x-amz-content-sha256") {
            Some("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") => {
                handle.chunked();
                &mut handle
            }
            Some("UNSIGNED-PAYLOAD") | None => {
                bail!(
                    Unsupported,
                    "the upload takes a STREAMING-AWS4-HMAC-SHA256-PAYLOAD body"
                )
            }
            Some(chunked) => {
                bail!(
                    InvalidInput,
                    "the upload takes a STREAMING-AWS4-HMAC-SHA256-PAYLOAD body, and the request names {chunked:?}"
                )
            }
        };

        // Call
        let dst = object;
        dst.copy_from_handle(src).await?;

        // Return
        handle.ok().await?.send().await
    }
}
