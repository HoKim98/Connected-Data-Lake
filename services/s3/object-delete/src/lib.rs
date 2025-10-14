use cdl::ConnectedDataLake;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
    method = "DELETE",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    let cdl = ConnectedDataLake::login(&request)?;
    let bucket = cdl.target_bucket()?;
    let object = bucket.target_object();

    // Delete object
    object.delete(RemoveOptions::File)?;
    response.set_status_code(StatusCode::Empty);
    Ok(response)
}
