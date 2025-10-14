use cdl::ConnectedDataLake;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}/?$",
    method = "HEAD",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    let cdl = ConnectedDataLake::login(&request)?;
    match cdl.target_bucket() {
        Ok(_) => Ok(response),
        Err(_) => {
            response.set_status_code(StatusCode::NotFound);
            Ok(response)
        }
    }
}
