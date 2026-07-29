use cdl::prelude::{
    models::api::get_object_lock_configuration::ObjectLockConfiguration, *,
};

pub(super) struct Api {
    pub(super) handle: HttpHandle,
}

impl Api {
    pub(super) async fn handle(self) -> Result<HttpResponse> {
        let Self { handle } = self;

        // Sign in
        let _ = ConnectedDataLake::login(&handle).await?;

        // Return
        let body = ObjectLockConfiguration { enabled: None };
        handle.ok().await?.xml(&body).await
    }
}
