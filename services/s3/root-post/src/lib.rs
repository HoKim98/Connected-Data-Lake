mod delete_object;

use serde::Deserialize;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[derive(Default, Deserialize)]
enum Delete {
    #[default]
    #[serde(rename = "")]
    Request,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    #[serde(default)]
    delete: Option<Delete>,
}

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}/?$",
    method = "POST",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    // Parse the user query
    let Query { delete } = request.query()?;

    // Call API
    if let Some(Delete::Request) = delete {
        // DeleteObject
        let api = self::delete_object::Api { request, response };
        api.handle()
    } else {
        let kind = ErrorKind::Http(StatusCode::BadRequest);
        let message = None;
        Err(Error { kind, message })
    }
}
