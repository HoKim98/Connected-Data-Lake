//! `GetBucketVersioning`.

use cdl::prelude::{
    models::api::get_bucket_versioning::VersioningConfiguration, *,
};

/// `GetBucketVersioning` of the target bucket.
pub(super) struct Api {
    /// The request.
    pub(super) handle: HttpHandle,
}

impl Api {
    /// Answers the versioning state of the target bucket.
    pub(super) async fn handle(self) -> Result<HttpResponse> {
        let Self { handle } = self;

        // Sign in
        let _ = ConnectedDataLake::login(&handle).await?;

        // Return
        let body = VersioningConfiguration {
            status: None,
            mfa_delete: None,
        };
        handle.ok().await?.xml(&body).await
    }
}
