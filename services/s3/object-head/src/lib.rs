use cdl::ConnectedDataLake;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
    method = "HEAD",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    let cdl = ConnectedDataLake::login(&request)?;

    let bucket = match cdl.target_bucket() {
        Ok(bucket) => bucket,
        Err(_) => {
            response.set_status_code(StatusCode::NotFound);
            return Ok(response);
        }
    };
    let object = match bucket.target_object().get() {
        Ok(object) => object,
        Err(_) => {
            response.set_status_code(StatusCode::NotFound);
            return Ok(response);
        }
    };

    // Attach metadata
    object.attach_metadata(response)

    // response.insert_header("content-type", "application/octat-stream");
    // response.insert_header("last-modified", "Thu, 1 Jan 1970 00:00:00 GMT");
    // response.set_content_length(10485760);
    // Ok(response)
}
