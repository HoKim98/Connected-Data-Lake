//! `GetObjectLockConfiguration`.

use cdl::prelude::{
    models::api::get_object_lock_configuration::ObjectLockConfiguration, *,
};

/// `GetObjectLockConfiguration` of the target bucket.
pub(super) struct Api {
    /// The request.
    pub(super) handle: HttpHandle,
}

impl Api {
    /// Answers the object lock state of the target bucket.
    pub(super) async fn handle(self) -> Result<HttpResponse> {
        let Self { handle } = self;

        // Sign in
        let _ = ConnectedDataLake::login(&handle).await?;

        // Return
        let body = ObjectLockConfiguration { enabled: None };
        handle.ok().await?.xml(&body).await
    }
}
