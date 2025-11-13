use cdl::prelude::*;

pub struct Api {
    pub handle: HttpHandle,
}

impl Api {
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
                // if let Some(len) = headers
                //     .get_first("x-amz-decoded-content-length")
                //     .as_deref()
                //     .and_then(|s| s.parse().ok())
                // {
                //     body.reserve(len)?;
                // }
                // body
                &mut handle
            }
            Some("UNSIGNED-PAYLOAD") | None => {
                // TODO: To be implemented!
                bail!(Unsupported, "Multipart upload is not supported yet")
            }
            Some(chunked) => {
                bail!(InvalidInput, "Unknown content hash: {chunked:?}")
            }
        };

        // Call
        let dst = object;
        dst.copy_from_handle(src).await?;

        // Return
        handle.ok().await?.send().await
    }
}
