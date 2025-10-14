use cdl::ConnectedDataLake;
use cdl_model_s3::api::copy_object::CopyObjectResult;
use wasm_direct_sdk::{prelude::*, proto::http::*};

#[rpc(
    route = r"^/[a-z0-9.-]{3,63}(/[A-Za-z0-9%_.-]+)+/?$",
    method = "PUT",
    arch = "CPU",
    protocol = "L7/http"
)]
fn handle(request: Request, response: Response) -> Result<Response> {
    let headers = request.headers();

    let cdl = ConnectedDataLake::login(&request)?;
    let bucket = cdl.target_bucket()?;
    let object = bucket.target_object();

    // Store data
    match headers.get_first("X-Amz-Copy-Source") {
        // CopyObject
        Some(from) => {
            let create = false;
            let from = cdl.bucket(&from, create)?.target_object();
            {
                let src = from.get()?;
                let dst = object.create()?;
                dst.copy_from(&src)?;
            }

            let body = CopyObjectResult {
                etag: None,
                last_modified: None,
            };
            response.with_body(&body, FileType::Xml)
        }
        // PutObject
        None => {
            let body = request.body()?;
            let from = match headers.get_first("x-amz-content-sha256").as_deref() {
                Some("STREAMING-AWS4-HMAC-SHA256-PAYLOAD") => {
                    body.chunked(ChunkMode::TransferEncoding);
                    // if let Some(len) = headers
                    //     .get_first("x-amz-decoded-content-length")
                    //     .as_deref()
                    //     .and_then(|s| s.parse().ok())
                    // {
                    //     body.reserve(len)?;
                    // }
                    // body
                    body
                }
                Some("UNSIGNED-PAYLOAD") | None => {
                    // TODO: To be implemented!
                    let kind = ErrorKind::Io(IoErrorKind::Unsupported);
                    let message = Some(format!("Multipart upload is not supported yet"));
                    return Err(Error { kind, message });
                }
                Some(chunked) => {
                    let kind = ErrorKind::Io(IoErrorKind::InvalidInput);
                    let message = Some(format!("Unknown content hash: {chunked:?}"));
                    return Err(Error { kind, message });
                }
            };
            {
                let src = &from;
                let dst = object.create()?;
                dst.copy_from_file(src)?;
            }

            Ok(response)
        }
    }
}
