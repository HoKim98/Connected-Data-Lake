extern crate alloc;

use alloc::vec::Vec;

use cdl::prelude::{
    models::api::delete_object::{Delete, DeleteResult, Deleted, Object},
    *,
};

pub(super) struct Api {
    pub handle: HttpHandle,
}

impl Api {
    pub(super) async fn handle(self) -> Result<HttpResponse> {
        let Self { mut handle } = self;
        let Delete { quiet, object } = handle.xml().await?;

        // Sign in
        let cdl = ConnectedDataLake::login(&handle).await?;
        let bucket = cdl.target_bucket().await?;

        // Delete object(s)
        let mut deleted = Vec::with_capacity(object.len());
        for Object { key } in object {
            bucket.object(&key)?.delete().await?;
            if !quiet {
                deleted.push(Deleted { key });
            }
        }

        // Return
        let body = DeleteResult { deleted };
        handle.ok().await?.xml(&body).await
    }
}
