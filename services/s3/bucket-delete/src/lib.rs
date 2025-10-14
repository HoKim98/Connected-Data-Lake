use cdl::ConnectedDataLake;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}/?$",
    method = "DELETE",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    let cdl = ConnectedDataLake::login(&request)?;
    let bucket = cdl.target_bucket()?;

    // Delete bucket
    bucket.delete()?;
    response.set_status_code(StatusCode::Empty);
    Ok(response)
}
