mod put_object;

use serde::Deserialize;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[derive(Default, Deserialize)]
enum Uploads {
    #[default]
    #[serde(rename = "")]
    Request,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Query {
    #[serde(default)]
    uploads: Option<Uploads>,
}

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
    method = "POST",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    // Parse the user query
    let Query { uploads } = request.query()?;

    // Call API
    if let Some(Uploads::Request) = uploads {
        // PutObject
        let api = self::put_object::Api { request, response };
        api.handle()
    } else {
        let kind = ErrorKind::Http(StatusCode::BadRequest);
        let message = None;
        Err(Error { kind, message })
    }
}
