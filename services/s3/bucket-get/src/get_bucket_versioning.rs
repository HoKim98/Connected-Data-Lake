use cdl::ConnectedDataLake;
use cdl_model_s3::api::get_bucket_versioning::VersioningConfiguration;
use wasm_direct_sdk::{prelude::*, proto::http::*};

pub struct Api {
    pub request: Request,
    pub response: Response,
}

impl Api {
    pub fn handle(self) -> Result<Response> {
        let Self { request, response } = self;

        // Login
        let _ = ConnectedDataLake::login(&request)?;

        let body = VersioningConfiguration {
            status: None,
            mfa_delete: None,
        };
        response.with_body(&body, FileType::Xml)
    }
}
