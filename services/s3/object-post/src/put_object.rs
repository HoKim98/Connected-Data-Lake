use cdl::ConnectedDataLake;
use wasm_direct_sdk::{prelude::*, proto::http::*};

pub struct Api {
    pub request: Request,
    pub response: Response,
}

impl Api {
    pub fn handle(self) -> Result<Response> {
        let Self { request, response } = self;

        let cdl = ConnectedDataLake::login(&request)?;
        let bucket = cdl.target_bucket()?;
        let object = bucket.target_object();

        // Store data
        let body = request.body()?;
        let headers = request.headers();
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
