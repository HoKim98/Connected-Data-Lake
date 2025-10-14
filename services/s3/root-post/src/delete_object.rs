use cdl::ConnectedDataLake;
use cdl_model_s3::api::delete_object::{Delete, DeleteResult, Deleted, Object};
use wasm_direct_sdk::{prelude::*, proto::http::*};

pub struct Api {
    pub request: Request,
    pub response: Response,
}

impl Api {
    pub fn handle(self) -> Result<Response> {
        let Self { request, response } = self;
        let Delete { quiet, object } = request.parse_body(FileType::Xml)?;

        // Login
        let cdl = ConnectedDataLake::login(&request)?;
        let bucket = cdl.target_bucket()?;

        // Delete object(s)
        let mut deleted = Vec::with_capacity(object.len());
        for Object { key } in object {
            bucket.object(&key).delete(RemoveOptions::All)?;
            if !quiet {
                deleted.push(Deleted { key });
            }
        }

        let body = DeleteResult { deleted };
        response.with_body(&body, FileType::Xml)
    }
}
